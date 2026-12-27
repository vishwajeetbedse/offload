#![forbid(unsafe_code)]

use std::io::IsTerminal;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::drives::{format_bytes, list_drives, DriveInfo};
use crate::recommend::{build_recommendations, RecommendationReport};
use crate::rules::{rule_catalog, ActionKind, RuleSpec};
use crate::scanner::{scan_path, ScanOptions, ScanResult};

#[derive(Debug, Parser)]
#[command(
    name = "offload",
    version,
    about = "Fast, read-only Windows disk inspector (Milestone 2)."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List mounted drives and space usage.
    Drives {
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Scan a path read-only and list largest subfolders.
    Scan {
        /// Directory or drive root to scan.
        path: String,
        /// Number of largest subfolders to list.
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Skip per-file metadata-only hard-link deduplication.
        #[arg(long)]
        no_hardlinks: bool,
        /// Worker thread count (defaults to logical cores).
        #[arg(long)]
        threads: Option<usize>,
        /// Collapse linear single-child folder chains in largest subfolders.
        #[arg(long)]
        collapse: bool,
        /// Show up to 20 sample access errors in text output.
        #[arg(long)]
        show_errors: bool,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Scan a path read-only and print dry-run cleanup/move recommendations.
    Recommend {
        /// Directory or drive root to scan.
        path: String,
        /// Maximum number of recommendations to list.
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Skip per-file metadata-only hard-link deduplication.
        #[arg(long)]
        no_hardlinks: bool,
        /// Worker thread count (defaults to logical cores).
        #[arg(long)]
        threads: Option<usize>,
        /// Include official-method and do-not-touch items in recommendations.
        #[arg(long)]
        all: bool,
        /// Show up to 20 sample access errors in text output.
        #[arg(long)]
        show_errors: bool,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List deterministic built-in classification rules.
    Rules {
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Escape control and Unicode bidi characters from untrusted file/folder names.
pub fn sanitize_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        if code < 0x20
            || (0x7F..=0x9F).contains(&code)
            || matches!(code, 0x061C | 0x200B..=0x200F | 0x2028 | 0x2029 | 0xFEFF)
            || (0x202A..=0x202E).contains(&code)
            || (0x2066..=0x2069).contains(&code)
        {
            if code <= 0xFF {
                out.push_str(&format!("\\x{code:02x}"));
            } else {
                out.push_str(&format!("\\u{code:04x}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn format_u64(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn print_drives_table(drives: &[DriveInfo]) {
    if drives.is_empty() {
        println!("No drives found.");
        return;
    }
    let header = format!(
        "{:<7} {:<10} {:<8} {:>12} {:>12} {:>12}  Note",
        "Drive", "Type", "FS", "Total", "Used", "Free"
    );
    println!("{header}");
    println!("{}", "-".repeat(header.len()));
    for d in drives {
        let fs = sanitize_text(d.filesystem.as_deref().unwrap_or("-"));
        let note = sanitize_text(
            d.error
                .as_deref()
                .or(d.volume_label.as_deref())
                .unwrap_or(""),
        );
        println!(
            "{:<7} {:<10} {:<8} {:>12} {:>12} {:>12}  {}",
            sanitize_text(&d.mount),
            d.drive_type,
            fs,
            format_bytes(d.total_bytes),
            format_bytes(d.used_bytes),
            format_bytes(d.free_bytes),
            note
        );
    }
}

fn action_kind_str(kind: ActionKind) -> &'static str {
    match kind {
        ActionKind::Cleanable => "cleanable",
        ActionKind::Movable => "movable",
        ActionKind::OfficialMethod => "official_method",
        ActionKind::Protected => "protected",
        ActionKind::Unknown => "unknown",
    }
}

fn print_rules_table(rules: &[RuleSpec]) {
    println!(
        "{:<22} {:<28} {:<16} {:<28} Method",
        "Rule ID", "Risk Label", "Action", "Scope"
    );
    println!(
        "{} {} {} {} {}",
        "-".repeat(22),
        "-".repeat(28),
        "-".repeat(16),
        "-".repeat(28),
        "-".repeat(32)
    );
    for r in rules {
        println!(
            "{:<22} {:<28} {:<16} {:<28} {}",
            r.rule_id,
            r.label,
            action_kind_str(r.action_kind),
            r.scope,
            r.method.unwrap_or("-")
        );
    }
}

fn print_sample_errors(scan: &ScanResult) {
    println!();
    if scan.errors.is_empty() {
        println!("Sample access errors:     (none)");
        return;
    }
    let shown = scan.errors.len().min(20);
    println!(
        "Sample access errors (showing {} of {}):",
        shown,
        format_u64(scan.error_count)
    );
    for err in scan.errors.iter().take(20) {
        let code = err
            .code
            .map(|c| format!(" (os error {c})"))
            .unwrap_or_default();
        println!(
            "  - {}{}: {}",
            sanitize_text(&err.path),
            code,
            sanitize_text(&err.message)
        );
    }
}

fn print_scan_report(r: &ScanResult, top: usize, show_errors: bool) {
    println!("Scan root:          {}", sanitize_text(&r.root));
    println!("Root risk label:    {}", r.root_risk_label);
    println!("Elapsed:            {:.2} s", r.elapsed_seconds);
    println!(
        "Files / folders:    {} / {}",
        format_u64(r.file_count),
        format_u64(r.dir_count)
    );
    println!(
        "Unique bytes:       {} ({} B)",
        format_bytes(Some(r.unique_bytes)),
        format_u64(r.unique_bytes)
    );
    println!(
        "Logical bytes:      {} ({} B)",
        format_bytes(Some(r.logical_bytes)),
        format_u64(r.logical_bytes)
    );
    println!(
        "Local bytes:        {} ({} B)",
        format_bytes(Some(r.local_bytes)),
        format_u64(r.local_bytes)
    );
    println!(
        "Cloud placeholders: {} ({})",
        format_u64(r.cloud_placeholder_count),
        format_bytes(Some(r.cloud_placeholder_bytes))
    );
    println!(
        "Skipped links:      junctions={}, symlinks={}, other={}",
        format_u64(r.junction_count),
        format_u64(r.symlink_count),
        format_u64(r.other_reparse_count)
    );
    let hl_mode = if r.check_hardlinks { "on" } else { "off" };
    println!(
        "Hard-link dupes:    {} (deduped {}, check={hl_mode})",
        format_u64(r.hardlink_duplicate_count),
        format_bytes(Some(r.hardlink_saved_bytes))
    );
    let trunc = if r.errors_truncated {
        " (sample truncated)"
    } else {
        ""
    };
    println!("Access errors:      {}{trunc}", format_u64(r.error_count));
    println!();
    println!(
        "Largest {} subfolder(s) (requested top {top}, unique bytes):",
        r.top_folders.len()
    );
    if r.top_folders.is_empty() {
        println!("  (none)");
    } else {
        println!(
            "  {:>12}  {:>9}  {:<30}  Path",
            "Unique", "Files", "Risk Label"
        );
        println!(
            "  {}  {}  {}  {}",
            "-".repeat(12),
            "-".repeat(9),
            "-".repeat(30),
            "-".repeat(40)
        );
        for f in &r.top_folders {
            println!(
                "  {:>12}  {:>9}  {:<30}  {}",
                format_bytes(Some(f.unique_bytes)),
                format_u64(f.file_count),
                f.risk_label,
                sanitize_text(&f.path)
            );
        }
    }
    if show_errors {
        print_sample_errors(r);
    }
}

fn print_recommend_report(
    scan: &ScanResult,
    report: &RecommendationReport,
    show_all: bool,
    show_errors: bool,
) {
    println!("READ-ONLY DRY RUN — nothing was moved or deleted");
    println!();
    println!(
        "Scan root:                {}",
        sanitize_text(&report.scan_root)
    );
    println!("Elapsed:                  {:.2} s", scan.elapsed_seconds);
    println!(
        "Files / folders:          {} / {}",
        format_u64(scan.file_count),
        format_u64(scan.dir_count)
    );
    let trunc = if scan.errors_truncated {
        " (sample truncated)"
    } else {
        ""
    };
    println!(
        "Access errors:            {}{trunc}",
        format_u64(scan.error_count)
    );
    match (
        &report.suggested_target_drive,
        report.suggested_target_free_bytes,
    ) {
        (Some(drive), Some(free)) => {
            println!(
                "Suggested target drive:   {} ({} free)",
                sanitize_text(drive),
                format_bytes(Some(free))
            );
        }
        _ => {
            println!("Suggested target drive:   (none)");
        }
    }
    println!();
    println!("Bucket totals (deduplicated per bucket; protected may overlap official):");
    println!(
        "  {:<30} {}",
        "usually safe to remove:",
        format_bytes(Some(report.usually_safe_bytes))
    );
    println!(
        "  {:<30} {}",
        "safe with a catch:",
        format_bytes(Some(report.safe_with_catch_bytes))
    );
    println!(
        "  {:<30} {}",
        "remove by the official method:",
        format_bytes(Some(report.official_method_bytes))
    );
    println!(
        "  {:<30} {}",
        "do not touch:",
        format_bytes(Some(report.protected_bytes))
    );
    println!();
    if !show_all {
        println!(
            "Showing actionable items only (use --all to include official method / do not touch):"
        );
    }
    println!("Recommendations ({}):", report.recommendations.len());
    if report.recommendations.is_empty() {
        println!("  (none)");
    } else {
        for (idx, rec) in report.recommendations.iter().enumerate() {
            println!(
                "  {}. [{}] {} | {} | {}",
                idx + 1,
                rec.risk_label,
                format_bytes(Some(rec.unique_bytes)),
                rec.rule_id,
                sanitize_text(&rec.path)
            );
            println!("     Reason: {}", rec.reason);
            if let Some(method) = rec.method {
                println!("     Method: {method}");
            }
        }
    }
    if show_errors {
        print_sample_errors(scan);
    }
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Drives { json } => {
            let drives = list_drives();
            if json {
                match serde_json::to_string_pretty(&drives) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("Error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                print_drives_table(&drives);
            }
            ExitCode::SUCCESS
        }
        Command::Scan {
            path,
            top,
            no_hardlinks,
            threads,
            collapse,
            show_errors,
            json,
        } => {
            let opts = ScanOptions {
                top,
                check_hardlinks: !no_hardlinks,
                threads,
                max_errors: 1000,
                collapse,
                collect_matches: false,
                show_progress: !json && std::io::stderr().is_terminal(),
            };
            let result = match scan_path(&path, &opts) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Error: {}", sanitize_text(&e.to_string()));
                    return ExitCode::FAILURE;
                }
            };
            if json {
                match serde_json::to_string_pretty(&result) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("Error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                print_scan_report(&result, top, show_errors);
            }
            ExitCode::SUCCESS
        }
        Command::Recommend {
            path,
            top,
            no_hardlinks,
            threads,
            all,
            show_errors,
            json,
        } => {
            let opts = ScanOptions {
                top,
                check_hardlinks: !no_hardlinks,
                threads,
                max_errors: 1000,
                collapse: false,
                collect_matches: true,
                show_progress: !json && std::io::stderr().is_terminal(),
            };
            let result = match scan_path(&path, &opts) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Error: {}", sanitize_text(&e.to_string()));
                    return ExitCode::FAILURE;
                }
            };
            let drives = list_drives();
            let report =
                build_recommendations(&result.root, &result.matched_folders, &drives, top, all);
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("Error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                print_recommend_report(&result, &report, all, show_errors);
            }
            ExitCode::SUCCESS
        }
        Command::Rules { json } => {
            let rules = rule_catalog();
            if json {
                match serde_json::to_string_pretty(&rules) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("Error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                print_rules_table(&rules);
            }
            ExitCode::SUCCESS
        }
    }
}
