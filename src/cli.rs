#![forbid(unsafe_code)]

use std::io::IsTerminal;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;

use crate::cleanup::{
    build_cleanup_plan, build_tx_cleanup_plan, execute_cleanup, CleanupPlan, CleanupPolicy,
    CleanupResult,
};
use crate::drives::{format_bytes, list_drives, DriveInfo};
use crate::journal::{Journal, TxRecord};
use crate::migrator::{build_plan, execute_move, undo_move, MovePlan, PreviewSystemAdapter};
use crate::recipe::{bundled_recipes, find_bundled_recipe, Recipe, SwitchOverOp};
use crate::recommend::{build_recommendations, RecommendationReport};
use crate::rules::{rule_catalog, ActionKind, RuleSpec};
use crate::scanner::{scan_path, ScanOptions, ScanResult};

#[derive(Debug, Parser)]
#[command(
    name = "offload",
    version,
    about = "Fast, local-first Windows disk inspector, staged migrator and safe cleanup preview (Milestone 5)."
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
    /// List bundled declarative migration recipes.
    Recipes {
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Preview or execute a staged, reversible migration for a bundled recipe.
    Move {
        /// Bundled recipe ID (see `offload recipes`).
        recipe_id: String,
        /// Target destination directory on the target NTFS drive.
        #[arg(long)]
        to: String,
        /// Optional override for the source directory.
        #[arg(long)]
        source: Option<String>,
        /// Directory for transaction journal state (required when --execute is set).
        #[arg(long)]
        state_dir: Option<String>,
        /// Execute the staged migration (default is read-only dry-run preview).
        #[arg(long)]
        execute: bool,
        /// Plan SHA-256 confirmation token printed by the dry-run preview.
        #[arg(long)]
        confirm: Option<String>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Preview or execute rollback of a staged migration transaction.
    Undo {
        /// Transaction ID from the journal.
        tx_id: String,
        /// Directory containing transaction journal state.
        #[arg(long)]
        state_dir: String,
        /// Execute the rollback (default is read-only dry-run preview).
        #[arg(long)]
        execute: bool,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List migration transactions recorded in a journal directory.
    Journal {
        /// Directory containing transaction journal state.
        #[arg(long)]
        state_dir: String,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Preview or confirm cleanup of a rule-matched directory (dry-run by default; live deletion gated).
    Cleanup {
        /// Directory path to inspect for cleanup.
        path: String,
        /// Execute cleanup (default is read-only dry-run preview; live deletion is currently gated).
        #[arg(long)]
        execute: bool,
        /// Plan SHA-256 confirmation token printed by the dry-run preview.
        #[arg(long)]
        confirm: Option<String>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Preview or confirm Stage 7 cleanup of the original directory for a completed migration transaction.
    CleanupTx {
        /// Transaction ID from the journal.
        tx_id: String,
        /// Directory containing transaction journal state.
        #[arg(long)]
        state_dir: String,
        /// Execute Stage 7 cleanup (default is read-only dry-run preview; live deletion is currently gated).
        #[arg(long)]
        execute: bool,
        /// Plan SHA-256 confirmation token printed by the dry-run preview.
        #[arg(long)]
        confirm: Option<String>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct MovePreviewJson<'a> {
    dry_run: bool,
    #[serde(flatten)]
    plan: &'a MovePlan,
    confirm_instruction: String,
}

#[derive(Serialize)]
struct UndoPreviewJson<'a> {
    dry_run: bool,
    reversible: bool,
    #[serde(flatten)]
    record: &'a TxRecord,
}

#[derive(Serialize)]
struct JournalListEntry<'a> {
    incomplete: bool,
    reversible: bool,
    #[serde(flatten)]
    record: &'a TxRecord,
}

#[derive(Serialize)]
struct CleanupPreviewJson<'a> {
    dry_run: bool,
    #[serde(flatten)]
    plan: &'a CleanupPlan,
    confirm_instruction: String,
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
                collect_tree: false,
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
                collect_tree: false,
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
        Command::Recipes { json } => {
            let recipes = bundled_recipes();
            if json {
                print_json(&recipes)
            } else {
                print_recipes_table(&recipes);
                ExitCode::SUCCESS
            }
        }
        Command::Move {
            recipe_id,
            to,
            source,
            state_dir,
            execute,
            confirm,
            json,
        } => handle_move(recipe_id, to, source, state_dir, execute, confirm, json),
        Command::Undo {
            tx_id,
            state_dir,
            execute,
            json,
        } => handle_undo(tx_id, state_dir, execute, json),
        Command::Journal { state_dir, json } => handle_journal(state_dir, json),
        Command::Cleanup {
            path,
            execute,
            confirm,
            json,
        } => handle_cleanup(path, execute, confirm, json),
        Command::CleanupTx {
            tx_id,
            state_dir,
            execute,
            confirm,
            json,
        } => handle_cleanup_tx(tx_id, state_dir, execute, confirm, json),
    }
}

fn print_json<T: Serialize + ?Sized>(value: &T) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {}", sanitize_text(&e.to_string()));
            ExitCode::FAILURE
        }
    }
}

fn switch_over_summary(op: SwitchOverOp) -> &'static str {
    match op {
        SwitchOverOp::EnvVar { name } => name.as_str(),
        SwitchOverOp::KnownFolder { folder } => folder.as_str(),
    }
}

fn print_recipes_table(recipes: &[Recipe]) {
    if recipes.is_empty() {
        println!("No bundled recipes found.");
        return;
    }
    println!(
        "{:<32} {:<30} {:<20} Method",
        "Recipe ID", "Risk Label", "Switch-Over"
    );
    println!(
        "{} {} {} {}",
        "-".repeat(32),
        "-".repeat(30),
        "-".repeat(20),
        "-".repeat(36)
    );
    for r in recipes {
        println!(
            "{:<32} {:<30} {:<20} {}",
            sanitize_text(&r.metadata.id),
            sanitize_text(&r.metadata.risk_label),
            switch_over_summary(r.switch_over),
            sanitize_text(&r.metadata.supported_method_summary)
        );
    }
}

fn print_move_preview(plan: &MovePlan, source_arg: Option<&str>) {
    println!("READ-ONLY DRY RUN — nothing was moved or deleted");
    println!();
    println!("tx_id:               {}", sanitize_text(&plan.tx_id));
    println!("recipe_id:           {}", sanitize_text(&plan.recipe_id));
    println!("risk_label:          {}", sanitize_text(&plan.risk_label));
    println!("source_dir:          {}", sanitize_text(&plan.source_dir));
    println!("staging_dir:         {}", sanitize_text(&plan.staging_dir));
    println!("target_dir:          {}", sanitize_text(&plan.target_dir));
    println!(
        "switch_over_key:     {}",
        sanitize_text(&plan.switch_over_key)
    );
    println!("file_count:          {}", format_u64(plan.file_count));
    println!(
        "unique_bytes:        {} ({} B)",
        format_bytes(Some(plan.unique_bytes)),
        format_u64(plan.unique_bytes)
    );
    println!(
        "required_free_bytes: {} ({} B)",
        format_bytes(Some(plan.required_free_bytes)),
        format_u64(plan.required_free_bytes)
    );
    println!(
        "target_free_bytes:   {} ({} B)",
        format_bytes(Some(plan.target_free_bytes)),
        format_u64(plan.target_free_bytes)
    );
    println!("plan_sha256:         {}", sanitize_text(&plan.plan_sha256));
    for note in &plan.notes {
        println!("Note: {}", sanitize_text(note));
    }
    println!();
    println!(
        "To execute, re-run with: {}",
        format_confirm_instruction(plan, source_arg)
    );
}

fn format_confirm_instruction(plan: &MovePlan, source_arg: Option<&str>) -> String {
    let source_part = source_arg
        .map(|s| format!(" --source \"{}\"", sanitize_text(s)))
        .unwrap_or_default();
    format!(
        "offload move {} --to \"{}\"{} --state-dir <STATE_DIR> --execute --confirm {}",
        sanitize_text(&plan.recipe_id),
        sanitize_text(&plan.target_dir),
        source_part,
        sanitize_text(&plan.plan_sha256)
    )
}

fn handle_move(
    recipe_id: String,
    to: String,
    source: Option<String>,
    state_dir: Option<String>,
    execute: bool,
    confirm: Option<String>,
    json: bool,
) -> ExitCode {
    let Some(recipe) = find_bundled_recipe(&recipe_id) else {
        eprintln!(
            "Error: unknown recipe '{}' (run `offload recipes` to list bundled recipes)",
            sanitize_text(&recipe_id)
        );
        return ExitCode::FAILURE;
    };

    let plan = match build_plan(&recipe, source.as_deref(), &to, &PreviewSystemAdapter) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Error: {}", sanitize_text(&e.to_string()));
            return ExitCode::FAILURE;
        }
    };

    if !execute {
        if json {
            let preview = MovePreviewJson {
                dry_run: true,
                plan: &plan,
                confirm_instruction: format_confirm_instruction(&plan, source.as_deref()),
            };
            return print_json(&preview);
        }
        print_move_preview(&plan, source.as_deref());
        return ExitCode::SUCCESS;
    }

    let confirm_sha256 = match confirm.as_deref() {
        Some(c) if c == plan.plan_sha256 => c,
        Some(_) => {
            eprintln!(
                "Error: --confirm SHA-256 does not match plan_sha256 {}; aborting without side effects",
                sanitize_text(&plan.plan_sha256)
            );
            return ExitCode::FAILURE;
        }
        None => {
            eprintln!(
                "Error: --execute requires --confirm {}; run without --execute first to preview",
                sanitize_text(&plan.plan_sha256)
            );
            return ExitCode::FAILURE;
        }
    };

    let Some(state_dir) = state_dir.filter(|s| !s.trim().is_empty()) else {
        eprintln!(
            "Error: --execute requires --state-dir <DIR> so journal state is never written to an unchosen folder"
        );
        return ExitCode::FAILURE;
    };

    let journal = match Journal::open(&state_dir) {
        Ok(j) => j,
        Err(e) => {
            eprintln!(
                "Error opening journal '{}': {}",
                sanitize_text(&state_dir),
                sanitize_text(&e.to_string())
            );
            return ExitCode::FAILURE;
        }
    };

    let record = match execute_move(
        &recipe,
        &plan,
        confirm_sha256,
        &journal,
        &PreviewSystemAdapter,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error: {}", sanitize_text(&e.to_string()));
            return ExitCode::FAILURE;
        }
    };

    if json {
        print_json(&record)
    } else {
        println!(
            "Transaction {} completed stage {:?} (original preserved).",
            sanitize_text(&record.tx_id),
            record.stage
        );
        ExitCode::SUCCESS
    }
}

fn handle_undo(tx_id: String, state_dir: String, execute: bool, json: bool) -> ExitCode {
    let journal_res = if execute {
        Journal::open(&state_dir)
    } else {
        Ok(Journal::open_readonly(&state_dir))
    };
    let journal = match journal_res {
        Ok(j) => j,
        Err(e) => {
            eprintln!(
                "Error opening journal '{}': {}",
                sanitize_text(&state_dir),
                sanitize_text(&e.to_string())
            );
            return ExitCode::FAILURE;
        }
    };

    let record = match journal.load(&tx_id) {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "Error loading transaction '{}': {}",
                sanitize_text(&tx_id),
                sanitize_text(&e.to_string())
            );
            return ExitCode::FAILURE;
        }
    };

    if !execute {
        if json {
            let preview = UndoPreviewJson {
                dry_run: true,
                reversible: record.stage.is_reversible(),
                record: &record,
            };
            return print_json(&preview);
        }
        println!("READ-ONLY DRY RUN — nothing was modified or deleted");
        println!();
        println!("tx_id:              {}", sanitize_text(&record.tx_id));
        println!("recipe_id:          {}", sanitize_text(&record.recipe_id));
        println!("stage:              {:?}", record.stage);
        println!("reversible:         {}", record.stage.is_reversible());
        println!(
            "switch_over_key:    {}",
            sanitize_text(&record.switch_over_key)
        );
        println!(
            "prior_switch_value: {}",
            sanitize_text(record.prior_switch_value.as_deref().unwrap_or("(unset)"))
        );
        println!("target_dir:         {}", sanitize_text(&record.target_dir));
        println!("source_dir:         {}", sanitize_text(&record.source_dir));
        return ExitCode::SUCCESS;
    }

    let updated = match undo_move(&tx_id, &journal, &PreviewSystemAdapter) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error: {}", sanitize_text(&e.to_string()));
            return ExitCode::FAILURE;
        }
    };

    if json {
        print_json(&updated)
    } else {
        println!(
            "Transaction {} rolled back to {:?} (original and target files preserved).",
            sanitize_text(&updated.tx_id),
            updated.stage
        );
        ExitCode::SUCCESS
    }
}

fn handle_journal(state_dir: String, json: bool) -> ExitCode {
    let journal = Journal::open_readonly(&state_dir);

    let records = match journal.list() {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "Error reading journal '{}': {}",
                sanitize_text(&state_dir),
                sanitize_text(&e.to_string())
            );
            return ExitCode::FAILURE;
        }
    };

    if json {
        let entries: Vec<JournalListEntry<'_>> = records
            .iter()
            .map(|record| JournalListEntry {
                incomplete: record.stage.is_incomplete(),
                reversible: record.stage.is_reversible(),
                record,
            })
            .collect();
        return print_json(&entries);
    }

    if records.is_empty() {
        println!(
            "No journal transactions found in {}.",
            sanitize_text(&state_dir)
        );
        return ExitCode::SUCCESS;
    }

    println!(
        "{:<28} {:<30} {:<24} {:<12} Target",
        "Transaction ID", "Recipe ID", "Stage", "Status"
    );
    println!(
        "{} {} {} {} {}",
        "-".repeat(28),
        "-".repeat(30),
        "-".repeat(24),
        "-".repeat(12),
        "-".repeat(30)
    );
    for r in &records {
        let status = if r.stage.is_incomplete() {
            "[INCOMPLETE]"
        } else {
            "[COMPLETE]"
        };
        println!(
            "{:<28} {:<30} {:<24} {:<12} {}",
            sanitize_text(&r.tx_id),
            sanitize_text(&r.recipe_id),
            format!("{:?}", r.stage),
            status,
            sanitize_text(&r.target_dir)
        );
    }
    ExitCode::SUCCESS
}

fn format_cleanup_confirm_instruction(plan: &CleanupPlan, state_dir: Option<&str>) -> String {
    match (&plan.tx_id, state_dir) {
        (Some(tx_id), Some(sd)) => format!(
            "offload cleanup-tx {} --state-dir \"{}\" --execute --confirm {}",
            sanitize_text(tx_id),
            sanitize_text(sd),
            sanitize_text(&plan.plan_sha256)
        ),
        _ => format!(
            "offload cleanup \"{}\" --execute --confirm {}",
            sanitize_text(&plan.path),
            sanitize_text(&plan.plan_sha256)
        ),
    }
}

fn print_cleanup_preview(plan: &CleanupPlan, state_dir: Option<&str>) {
    println!("READ-ONLY DRY RUN — nothing was deleted");
    println!();
    if let Some(tx_id) = &plan.tx_id {
        println!("tx_id:                 {}", sanitize_text(tx_id));
    }
    println!("path:                  {}", sanitize_text(&plan.path));
    println!("risk_label:            {}", sanitize_text(&plan.risk_label));
    println!(
        "rule_id:               {}",
        sanitize_text(plan.rule_id.as_deref().unwrap_or("-"))
    );
    println!("file_count:            {}", format_u64(plan.file_count));
    println!("dir_count:             {}", format_u64(plan.dir_count));
    println!(
        "logical_bytes:         {} ({} B)",
        format_bytes(Some(plan.logical_bytes)),
        format_u64(plan.logical_bytes)
    );
    println!(
        "unique_bytes:          {} ({} B)",
        format_bytes(Some(plan.unique_bytes)),
        format_u64(plan.unique_bytes)
    );
    println!(
        "reclaimable_bytes:     {} ({} B)",
        format_bytes(Some(plan.reclaimable_bytes)),
        format_u64(plan.reclaimable_bytes)
    );
    println!(
        "hardlink_shared_files: {}",
        format_u64(plan.hardlink_shared_files)
    );
    for w in &plan.warnings {
        println!("Warning: {}", sanitize_text(w));
    }
    println!(
        "plan_sha256:           {}",
        sanitize_text(&plan.plan_sha256)
    );
    println!();
    println!(
        "To execute, re-run with: {}",
        format_cleanup_confirm_instruction(plan, state_dir)
    );
}

fn print_cleanup_result(res: &CleanupResult, json: bool) -> ExitCode {
    if json {
        print_json(res)
    } else {
        println!(
            "Cleaned up {} ({} files, {} dirs, ~{} freed).",
            sanitize_text(&res.path),
            format_u64(res.removed_files),
            format_u64(res.removed_dirs),
            format_bytes(Some(res.estimated_freed_bytes))
        );
        ExitCode::SUCCESS
    }
}

fn verify_cleanup_confirm<'a>(
    plan: &CleanupPlan,
    confirm: Option<&'a str>,
) -> Result<&'a str, ExitCode> {
    match confirm {
        Some(c) if c == plan.plan_sha256 => Ok(c),
        Some(_) => {
            eprintln!(
                "Error: --confirm SHA-256 does not match plan_sha256 {}; aborting without side effects",
                sanitize_text(&plan.plan_sha256)
            );
            Err(ExitCode::FAILURE)
        }
        None => {
            eprintln!(
                "Error: --execute requires --confirm {}; run without --execute first to preview",
                sanitize_text(&plan.plan_sha256)
            );
            Err(ExitCode::FAILURE)
        }
    }
}

fn handle_cleanup(path: String, execute: bool, confirm: Option<String>, json: bool) -> ExitCode {
    let plan = match build_cleanup_plan(&path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Error: {}", sanitize_text(&e.to_string()));
            return ExitCode::FAILURE;
        }
    };

    if !execute {
        if json {
            let preview = CleanupPreviewJson {
                dry_run: true,
                plan: &plan,
                confirm_instruction: format_cleanup_confirm_instruction(&plan, None),
            };
            return print_json(&preview);
        }
        print_cleanup_preview(&plan, None);
        return ExitCode::SUCCESS;
    }

    let confirm_sha256 = match verify_cleanup_confirm(&plan, confirm.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };

    match execute_cleanup(&plan, confirm_sha256, CleanupPolicy::LiveGated, None) {
        Ok(res) => print_cleanup_result(&res, json),
        Err(e) => {
            eprintln!("Error: {}", sanitize_text(&e.to_string()));
            ExitCode::FAILURE
        }
    }
}

fn handle_cleanup_tx(
    tx_id: String,
    state_dir: String,
    execute: bool,
    confirm: Option<String>,
    json: bool,
) -> ExitCode {
    let ro_journal = Journal::open_readonly(&state_dir);
    let plan = match build_tx_cleanup_plan(&tx_id, &ro_journal) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Error: {}", sanitize_text(&e.to_string()));
            return ExitCode::FAILURE;
        }
    };

    if !execute {
        if json {
            let preview = CleanupPreviewJson {
                dry_run: true,
                plan: &plan,
                confirm_instruction: format_cleanup_confirm_instruction(&plan, Some(&state_dir)),
            };
            return print_json(&preview);
        }
        print_cleanup_preview(&plan, Some(&state_dir));
        return ExitCode::SUCCESS;
    }

    let confirm_sha256 = match verify_cleanup_confirm(&plan, confirm.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let policy = CleanupPolicy::LiveGated;
    if policy == CleanupPolicy::LiveGated {
        eprintln!("Error: Live deletion is disabled until Windows VM verification.");
        return ExitCode::FAILURE;
    }

    let journal = match Journal::open(&state_dir) {
        Ok(j) => j,
        Err(e) => {
            eprintln!(
                "Error opening journal '{}': {}",
                sanitize_text(&state_dir),
                sanitize_text(&e.to_string())
            );
            return ExitCode::FAILURE;
        }
    };

    match execute_cleanup(&plan, confirm_sha256, policy, Some(&journal)) {
        Ok(res) => print_cleanup_result(&res, json),
        Err(e) => {
            eprintln!("Error: {}", sanitize_text(&e.to_string()));
            ExitCode::FAILURE
        }
    }
}
