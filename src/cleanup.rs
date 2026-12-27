#![forbid(unsafe_code)]

//! Confirmed, link-safe cleanup engine (Milestone 5).
//!
//! All live deletions remain gated behind [`CleanupPolicy::LiveGated`] until
//! verified in a disposable Windows VM.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::journal::{Journal, TxRecord, TxStage};
use crate::recipe::find_bundled_recipe;
use crate::rules::{normalize_for_match, ActionKind, Classifier};
use crate::scanner::{scan_path, strip_extended_path, to_extended_path, ScanOptions, ScanResult};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupKind {
    RuleBased,
    TxOriginal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupPolicy {
    LiveGated,
    /// Strictly for isolated `tempdir()` fixture tests and future VM-verified callers.
    FixtureAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CleanupPlan {
    pub kind: CleanupKind,
    pub tx_id: Option<String>,
    pub path: String,
    pub risk_label: String,
    pub rule_id: Option<String>,
    pub file_count: u64,
    pub dir_count: u64,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
    pub reclaimable_bytes: u64,
    pub hardlink_shared_files: u64,
    pub warnings: Vec<String>,
    pub plan_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CleanupResult {
    pub path: String,
    pub removed_files: u64,
    pub removed_dirs: u64,
    pub estimated_freed_bytes: u64,
    pub hardlink_shared_skipped_bytes: u64,
    pub tx_id: Option<String>,
}

#[derive(Debug, Default)]
struct TreeLinkStats {
    file_count: u64,
    dir_count: u64,
    logical_bytes: u64,
    reclaimable_bytes: u64,
    hardlink_shared_files: u64,
}

#[derive(Debug, Default)]
struct RemoveOutcome {
    removed_files: u64,
    removed_dirs: u64,
    estimated_freed_bytes: u64,
    hardlink_shared_skipped_bytes: u64,
}

/// Builds a read-only cleanup preview plan for a rule-matched directory.
pub fn build_cleanup_plan(path: &str) -> io::Result<CleanupPlan> {
    build_cleanup_plan_impl(path, false)
}

/// Builds a read-only cleanup preview plan for the preserved original directory of a
/// completed Milestone 4 transaction in [`TxStage::AwaitingCleanupDecision`].
pub fn build_tx_cleanup_plan(tx_id: &str, journal: &Journal) -> io::Result<CleanupPlan> {
    let record = journal.load(tx_id)?;
    if record.stage != TxStage::AwaitingCleanupDecision {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "transaction '{}' is in stage {:?}; only AwaitingCleanupDecision may be cleaned up",
                record.tx_id, record.stage
            ),
        ));
    }

    let source_dir = absolutize_clean(&record.source_dir)?;
    let target_dir = absolutize_clean(&record.target_dir)?;

    if paths_overlap(&source_dir, &target_dir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("source_dir '{source_dir}' and target_dir '{target_dir}' must not overlap"),
        ));
    }

    let classifier = Classifier::from_env();
    ensure_target_allowed(&classifier, &source_dir, CleanupKind::TxOriginal, false)?;
    verify_tx_target_intact(&record, &target_dir)?;

    ensure_no_reparse_ancestors(&source_dir, "source_dir")?;
    ensure_real_directory(&source_dir, "source_dir")?;

    let scan = scan_for_cleanup(&source_dir)?;
    let stats = inspect_reclaimable_tree(&source_dir)?;
    ensure_scan_matches_stats(&scan, &stats, &source_dir)?;

    let cls = classifier.classify(&source_dir);
    let recipe_label = find_bundled_recipe(&record.recipe_id).map(|r| r.metadata.risk_label);
    let risk_label = recipe_label.unwrap_or_else(|| {
        if cls.label != "unknown" {
            cls.label.to_string()
        } else {
            "safe with a catch".to_string()
        }
    });
    let rule_id = cls
        .rule_id
        .map(str::to_string)
        .or_else(|| Some(record.recipe_id.clone()));

    let mut warnings = vec![format!(
        "Removing original '{}' will permanently end rollback capability for transaction '{}'.",
        source_dir, record.tx_id
    )];
    append_hardlink_warning(&mut warnings, stats.hardlink_shared_files);

    let plan_sha256 = compute_plan_sha256(
        CleanupKind::TxOriginal,
        Some(&record.tx_id),
        &source_dir,
        rule_id.as_deref(),
        scan.file_count,
        scan.dir_count,
        scan.logical_bytes,
        scan.unique_bytes,
        stats.reclaimable_bytes,
        stats.hardlink_shared_files,
        &risk_label,
    );

    Ok(CleanupPlan {
        kind: CleanupKind::TxOriginal,
        tx_id: Some(record.tx_id),
        path: source_dir,
        risk_label,
        rule_id,
        file_count: scan.file_count,
        dir_count: scan.dir_count,
        logical_bytes: scan.logical_bytes,
        unique_bytes: scan.unique_bytes,
        reclaimable_bytes: stats.reclaimable_bytes,
        hardlink_shared_files: stats.hardlink_shared_files,
        warnings,
        plan_sha256,
    })
}

/// Executes a confirmed [`CleanupPlan`] bottom-up without following links or reparse points.
pub fn execute_cleanup(
    plan: &CleanupPlan,
    confirm_sha256: &str,
    policy: CleanupPolicy,
    journal: Option<&Journal>,
) -> io::Result<CleanupResult> {
    let expected_sha256 = compute_plan_sha256(
        plan.kind,
        plan.tx_id.as_deref(),
        &plan.path,
        plan.rule_id.as_deref(),
        plan.file_count,
        plan.dir_count,
        plan.logical_bytes,
        plan.unique_bytes,
        plan.reclaimable_bytes,
        plan.hardlink_shared_files,
        &plan.risk_label,
    );
    if confirm_sha256 != plan.plan_sha256 || plan.plan_sha256 != expected_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cleanup confirmation SHA-256 mismatch; aborting without side effects",
        ));
    }

    if policy == CleanupPolicy::LiveGated {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Live deletion is disabled until Windows VM verification.",
        ));
    }

    if matches!(
        plan.risk_label.as_str(),
        "unknown" | "do not touch" | "remove by the official method"
    ) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing cleanup for risk_label '{}'", plan.risk_label),
        ));
    }

    let abs_path = absolutize_clean(&plan.path)?;
    if normalize_for_match(&abs_path) != normalize_for_match(&plan.path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cleanup plan path is not canonical",
        ));
    }

    let classifier = Classifier::from_env();
    let allow_fixture_unknown = {
        #[cfg(test)]
        {
            plan.kind == CleanupKind::RuleBased
                && plan.rule_id.as_deref() == Some("fixture-temp")
                && is_under_temp_dir(&abs_path)
        }
        #[cfg(not(test))]
        {
            false
        }
    };
    ensure_target_allowed(&classifier, &abs_path, plan.kind, allow_fixture_unknown)?;

    let mut tx_record: Option<TxRecord> = None;
    match plan.kind {
        CleanupKind::RuleBased => {
            if plan.tx_id.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "rule-based cleanup plan must not carry a tx_id",
                ));
            }
        }
        CleanupKind::TxOriginal => {
            let tx_id = plan.tx_id.as_deref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tx cleanup plan requires tx_id",
                )
            })?;
            let j = journal.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tx cleanup execution requires a Journal reference",
                )
            })?;
            let record = j.load(tx_id)?;
            if record.stage != TxStage::AwaitingCleanupDecision {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "transaction '{}' is in stage {:?}; only AwaitingCleanupDecision may be cleaned up",
                        record.tx_id, record.stage
                    ),
                ));
            }
            let rec_source = absolutize_clean(&record.source_dir)?;
            if normalize_for_match(&rec_source) != normalize_for_match(&abs_path) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tx cleanup plan path does not match journal source_dir",
                ));
            }
            let target_dir = absolutize_clean(&record.target_dir)?;
            if paths_overlap(&abs_path, &target_dir) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "source_dir and target_dir must not overlap",
                ));
            }
            verify_tx_target_intact(&record, &target_dir)?;
            tx_record = Some(record);
        }
    }

    // Re-verify ancestors, target directory, and scan totals immediately before deletion (TOCTOU guard).
    ensure_no_reparse_ancestors(&abs_path, "cleanup_path")?;
    ensure_real_directory(&abs_path, "cleanup_path")?;

    let live_scan = scan_for_cleanup(&abs_path)?;
    let live_stats = inspect_reclaimable_tree(&abs_path)?;
    ensure_scan_matches_stats(&live_scan, &live_stats, &abs_path)?;

    if live_scan.file_count != plan.file_count
        || live_scan.dir_count != plan.dir_count
        || live_scan.logical_bytes != plan.logical_bytes
        || live_scan.unique_bytes != plan.unique_bytes
        || live_stats.reclaimable_bytes != plan.reclaimable_bytes
        || live_stats.hardlink_shared_files != plan.hardlink_shared_files
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "cleanup target '{}' changed between preview and execute (preview files={}, bytes={}; live files={}, bytes={}); aborting",
                abs_path,
                plan.file_count,
                plan.logical_bytes,
                live_scan.file_count,
                live_scan.logical_bytes
            ),
        ));
    }

    let mut outcome = RemoveOutcome::default();
    remove_tree_bottom_up(&fs_path(&abs_path), &mut outcome)?;

    if let (Some(j), Some(mut rec)) = (journal, tx_record) {
        j.record_stage(
            &mut rec,
            TxStage::CleanedUp,
            format!(
                "Cleaned up original '{}' ({} files, {} dirs, ~{} bytes freed)",
                abs_path,
                outcome.removed_files,
                outcome.removed_dirs,
                outcome.estimated_freed_bytes
            ),
        )?;
    }

    Ok(CleanupResult {
        path: abs_path,
        removed_files: outcome.removed_files,
        removed_dirs: outcome.removed_dirs,
        estimated_freed_bytes: outcome.estimated_freed_bytes,
        hardlink_shared_skipped_bytes: outcome.hardlink_shared_skipped_bytes,
        tx_id: plan.tx_id.clone(),
    })
}

fn build_cleanup_plan_impl(path: &str, allow_fixture_unknown: bool) -> io::Result<CleanupPlan> {
    let abs_path = absolutize_clean(path)?;
    let classifier = Classifier::from_env();
    let cls = ensure_target_allowed(
        &classifier,
        &abs_path,
        CleanupKind::RuleBased,
        allow_fixture_unknown,
    )?;

    ensure_no_reparse_ancestors(&abs_path, "cleanup_path")?;
    ensure_real_directory(&abs_path, "cleanup_path")?;

    let scan = scan_for_cleanup(&abs_path)?;
    let stats = inspect_reclaimable_tree(&abs_path)?;
    ensure_scan_matches_stats(&scan, &stats, &abs_path)?;

    let (risk_label, rule_id, mut warnings) = if cls.label == "unknown" && allow_fixture_unknown {
        (
            "usually safe to remove".to_string(),
            Some("fixture-temp".to_string()),
            vec!["Fixture tempdir cleanup plan (test-only rule bypass).".to_string()],
        )
    } else {
        let mut w = Vec::new();
        if cls.label == "safe with a catch" {
            w.push(format!("Safe with a catch: {}", cls.reason));
        }
        (cls.label.to_string(), cls.rule_id.map(str::to_string), w)
    };
    append_hardlink_warning(&mut warnings, stats.hardlink_shared_files);

    let plan_sha256 = compute_plan_sha256(
        CleanupKind::RuleBased,
        None,
        &abs_path,
        rule_id.as_deref(),
        scan.file_count,
        scan.dir_count,
        scan.logical_bytes,
        scan.unique_bytes,
        stats.reclaimable_bytes,
        stats.hardlink_shared_files,
        &risk_label,
    );

    Ok(CleanupPlan {
        kind: CleanupKind::RuleBased,
        tx_id: None,
        path: abs_path,
        risk_label,
        rule_id,
        file_count: scan.file_count,
        dir_count: scan.dir_count,
        logical_bytes: scan.logical_bytes,
        unique_bytes: scan.unique_bytes,
        reclaimable_bytes: stats.reclaimable_bytes,
        hardlink_shared_files: stats.hardlink_shared_files,
        warnings,
        plan_sha256,
    })
}

#[cfg(test)]
fn build_cleanup_plan_for_fixture(path: &str) -> io::Result<CleanupPlan> {
    let abs = absolutize_clean(path)?;
    if !is_under_temp_dir(&abs) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("fixture cleanup helper only allows paths inside tempdir: '{abs}'"),
        ));
    }
    build_cleanup_plan_impl(&abs, true)
}

#[cfg(test)]
fn is_under_temp_dir(abs_path: &str) -> bool {
    let Ok(temp_abs) = absolutize_clean(&std::env::temp_dir().to_string_lossy()) else {
        return false;
    };
    let norm_path = normalize_for_match(abs_path);
    let norm_temp = normalize_for_match(&temp_abs);
    if norm_path == norm_temp {
        return false;
    }
    norm_path
        .strip_prefix(&norm_temp)
        .is_some_and(|rest| rest.starts_with('\\'))
}

fn verify_tx_target_intact(record: &TxRecord, target_dir: &str) -> io::Result<()> {
    ensure_no_reparse_ancestors(target_dir, "target_dir")?;
    ensure_real_directory(target_dir, "target_dir")?;

    let target_scan = scan_path(
        target_dir,
        &ScanOptions {
            top: 0,
            check_hardlinks: true,
            ..ScanOptions::default()
        },
    )?;

    if target_scan.error_count > 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "target_dir '{target_dir}' had {} scan errors; refusing original cleanup",
                target_scan.error_count
            ),
        ));
    }
    if target_scan.cloud_placeholder_count > 0
        || target_scan.junction_count > 0
        || target_scan.symlink_count > 0
        || target_scan.other_reparse_count > 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "target_dir '{target_dir}' contains unsupported entries (cloud_placeholders={}, junctions={}, symlinks={}, other_reparse={}); refusing original cleanup",
                target_scan.cloud_placeholder_count,
                target_scan.junction_count,
                target_scan.symlink_count,
                target_scan.other_reparse_count
            ),
        ));
    }
    if record.file_count > 0 && target_scan.file_count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("target_dir '{target_dir}' is empty; refusing original cleanup"),
        ));
    }
    if target_scan.file_count < record.file_count || target_scan.unique_bytes < record.total_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "target_dir '{target_dir}' has fewer files/bytes than recorded (expected >= {} files / {} bytes, found {} files / {} bytes)",
                record.file_count,
                record.total_bytes,
                target_scan.file_count,
                target_scan.unique_bytes
            ),
        ));
    }
    Ok(())
}

fn scan_for_cleanup(abs_path: &str) -> io::Result<ScanResult> {
    let scan = scan_path(
        abs_path,
        &ScanOptions {
            top: 0,
            check_hardlinks: true,
            ..ScanOptions::default()
        },
    )?;

    if scan.error_count > 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "cleanup target '{abs_path}' had {} scan errors; incomplete visibility",
                scan.error_count
            ),
        ));
    }
    // `scan_path` classifies cloud reparse tags via `crate::scanner::is_cloud_reparse_tag`
    // and cloud file attributes via `is_cloud_placeholder`; any reparse point or
    // placeholder is also rejected per-entry by `FILE_ATTRIBUTE_REPARSE_POINT` in
    // `inspect_reclaimable_tree` and `remove_tree_bottom_up`.
    if scan.cloud_placeholder_count > 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "cleanup target '{abs_path}' contains {} cloud placeholder(s); refusing cleanup",
                scan.cloud_placeholder_count
            ),
        ));
    }
    if scan.junction_count > 0 || scan.symlink_count > 0 || scan.other_reparse_count > 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "cleanup target '{abs_path}' contains reparse points (junctions={}, symlinks={}, other={}); refusing cleanup",
                scan.junction_count, scan.symlink_count, scan.other_reparse_count
            ),
        ));
    }
    Ok(scan)
}

fn ensure_scan_matches_stats(
    scan: &ScanResult,
    stats: &TreeLinkStats,
    abs_path: &str,
) -> io::Result<()> {
    if scan.file_count != stats.file_count
        || scan.dir_count != stats.dir_count
        || scan.logical_bytes != stats.logical_bytes
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("concurrent modification detected while inspecting '{abs_path}'"),
        ));
    }
    Ok(())
}

fn ensure_target_allowed(
    classifier: &Classifier,
    abs_path: &str,
    kind: CleanupKind,
    allow_fixture_unknown: bool,
) -> io::Result<crate::rules::Classification> {
    let norm = normalize_for_match(abs_path);
    if is_drive_or_unc_root(&norm) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("drive or share root '{abs_path}' is hard-blocked from cleanup"),
        ));
    }
    if is_bare_users_or_profile_root(&norm) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("user root '{abs_path}' is hard-blocked from cleanup"),
        ));
    }
    if is_hard_blocked_system_prefix(&norm) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("system path '{abs_path}' is hard-blocked from cleanup"),
        ));
    }

    let cls = classifier.classify(abs_path);
    if cls.action_kind == ActionKind::Protected
        || cls.action_kind == ActionKind::OfficialMethod
        || matches!(cls.label, "do not touch" | "remove by the official method")
        || matches!(
            cls.rule_id,
            Some("os-critical-system" | "os-windows-root" | "os-program-files")
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "path '{abs_path}' is blocked by classification '{}' ({})",
                cls.label,
                cls.rule_id.unwrap_or("protected")
            ),
        ));
    }

    if kind == CleanupKind::RuleBased
        && (cls.action_kind == ActionKind::Unknown || cls.label == "unknown")
        && !allow_fixture_unknown
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("path '{abs_path}' is classified as 'unknown'; leaving untouched"),
        ));
    }

    Ok(cls)
}

fn is_drive_or_unc_root(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == br":\" {
        return true;
    }
    if let Some(rest) = norm.strip_prefix(r"\\") {
        let components = rest.split('\\').filter(|s| !s.is_empty()).count();
        return components <= 2;
    }
    false
}

fn is_bare_users_or_profile_root(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    if bytes.len() < 8 || !bytes[0].is_ascii_alphabetic() || &bytes[1..8] != br":\users" {
        return false;
    }
    if norm.len() == 8 {
        return true;
    }
    if bytes[8] == b'\\' {
        let tail = &norm[9..];
        return !tail.contains('\\');
    }
    false
}

fn is_hard_blocked_system_prefix(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || &bytes[1..3] != br":\" {
        return false;
    }
    let after_drive = &norm[3..];
    // Note: VM-phase hardening in `win32.rs` should resolve 8.3 names via `GetLongPathNameW`;
    // until then, reject common Windows/Program Files 8.3 short-name prefixes explicitly.
    if after_drive
        .split('\\')
        .any(|seg| seg.starts_with("progra~") || seg.starts_with("window~"))
    {
        return true;
    }
    const BLOCKED_DRIVE_PREFIXES: &[&str] = &[
        "windows",
        "windows.old",
        "program files",
        "program files (x86)",
        "programw6432",
        "system volume information",
        "recovery",
        "boot",
        "$recycle.bin",
    ];
    for protected in BLOCKED_DRIVE_PREFIXES {
        if after_drive == *protected
            || after_drive
                .strip_prefix(protected)
                .is_some_and(|rest| rest.starts_with('\\'))
        {
            return true;
        }
    }
    false
}

fn absolutize_clean(path: &str) -> io::Result<String> {
    let raw = path.trim();
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must not be empty",
        ));
    }

    let slash_norm = raw.replace('/', "\\");
    let lower = slash_norm.to_ascii_lowercase();
    if lower.starts_with(r"\\.\")
        || lower.starts_with(r"\\?\unc\")
        || lower.starts_with(r"\\?\globalroot")
        || lower.starts_with(r"\\?\volume{")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("device or UNC namespace path '{raw}' is hard-blocked from cleanup"),
        ));
    }
    if let Some(after_ext) = lower.strip_prefix(r"\\?\") {
        let b = after_ext.as_bytes();
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || &b[1..3] != br":\" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("extended device namespace path '{raw}' is hard-blocked from cleanup"),
            ));
        }
    } else if lower.starts_with(r"\\") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("UNC path '{raw}' is hard-blocked from cleanup"),
        ));
    }

    let stripped = strip_extended_path(&slash_norm);
    // Reject bare drive-letter references such as `C:` before `std::path::absolute`
    // expands them into the process's current working directory on that drive.
    if stripped.len() == 2
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("drive root '{stripped}' is hard-blocked from cleanup"),
        ));
    }
    let abs = std::path::absolute(Path::new(&stripped))?;
    let mut s = abs.to_string_lossy().into_owned();
    if s.starts_with(r"\\") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("UNC or device path '{s}' is hard-blocked from cleanup"),
        ));
    }
    while s.len() > 3 && (s.ends_with('\\') || s.ends_with('/')) {
        s.pop();
    }
    Ok(s)
}

fn paths_overlap(a: &str, b: &str) -> bool {
    let na = normalize_for_match(a);
    let nb = normalize_for_match(b);
    is_same_or_descendant(&na, &nb) || is_same_or_descendant(&nb, &na)
}

fn is_same_or_descendant(path: &str, ancestor: &str) -> bool {
    if path == ancestor {
        return true;
    }
    if ancestor.ends_with('\\') {
        path.starts_with(ancestor)
    } else {
        path.strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('\\'))
    }
}

fn fs_path(path: impl AsRef<Path>) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(to_extended_path(&path.as_ref().to_string_lossy()))
    }
    #[cfg(not(windows))]
    {
        path.as_ref().to_path_buf()
    }
}

fn is_reparse_or_placeholder(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        // `FILE_ATTRIBUTE_REPARSE_POINT` covers symlinks, junctions, mount points,
        // and hydrated cloud reparse points (`crate::scanner::is_cloud_reparse_tag`).
        let attrs = meta.file_attributes();
        if (attrs & crate::scanner::FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || crate::scanner::is_cloud_placeholder(attrs)
        {
            return true;
        }
    }
    false
}

fn ensure_no_reparse_ancestors(path: &str, label: &str) -> io::Result<()> {
    for anc in Path::new(path).ancestors() {
        if anc.parent().is_none() || anc.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(fs_path(anc)) {
            Ok(meta) => {
                if is_reparse_or_placeholder(&meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{label} ancestor '{}' is a symlink, junction, or cloud placeholder",
                            anc.display()
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn ensure_real_directory(path: &str, label: &str) -> io::Result<()> {
    let meta = fs::symlink_metadata(fs_path(path))?;
    if is_reparse_or_placeholder(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label} '{path}' is a symlink, junction, or cloud placeholder"),
        ));
    }
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{label} '{path}' is not a directory"),
        ));
    }
    Ok(())
}

fn query_n_links(ext_path: &Path) -> io::Result<u32> {
    #[cfg(windows)]
    {
        let s = ext_path.to_string_lossy();
        let info = crate::win32::file_link_info(&s)?;
        Ok(info.n_links)
    }
    #[cfg(not(windows))]
    {
        let _ = ext_path;
        Ok(1)
    }
}

fn inspect_reclaimable_tree(root: &str) -> io::Result<TreeLinkStats> {
    let root_ext = fs_path(root);
    let root_meta = fs::symlink_metadata(&root_ext)?;
    if is_reparse_or_placeholder(&root_meta) || !root_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cleanup target '{root}' is not a plain directory"),
        ));
    }

    let mut stats = TreeLinkStats {
        dir_count: 1,
        ..TreeLinkStats::default()
    };
    let mut stack = vec![root_ext];

    while let Some(cur_dir) = stack.pop() {
        for entry in fs::read_dir(&cur_dir)? {
            let entry = entry?;
            let child_ext = cur_dir.join(entry.file_name());
            let meta = fs::symlink_metadata(&child_ext)?;
            if is_reparse_or_placeholder(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "encountered symlink, junction, or placeholder at '{}'",
                        strip_extended_path(&child_ext.to_string_lossy())
                    ),
                ));
            }
            if meta.is_dir() {
                stats.dir_count += 1;
                stack.push(child_ext);
            } else if meta.is_file() {
                let size = meta.len();
                stats.file_count += 1;
                stats.logical_bytes += size;
                let n_links = query_n_links(&child_ext)?;
                if n_links == 1 {
                    stats.reclaimable_bytes += size;
                } else {
                    stats.hardlink_shared_files += 1;
                }
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unsupported entry type at '{}'",
                        strip_extended_path(&child_ext.to_string_lossy())
                    ),
                ));
            }
        }
    }

    Ok(stats)
}

fn remove_tree_bottom_up(dir_ext: &Path, outcome: &mut RemoveOutcome) -> io::Result<()> {
    let dir_meta = fs::symlink_metadata(dir_ext)?;
    if is_reparse_or_placeholder(&dir_meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to descend into or remove symlink/junction/placeholder '{}'",
                strip_extended_path(&dir_ext.to_string_lossy())
            ),
        ));
    }
    if !dir_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!(
                "expected directory at '{}'",
                strip_extended_path(&dir_ext.to_string_lossy())
            ),
        ));
    }

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir_ext)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_ext = dir_ext.join(entry.file_name());
        entries.push((name, child_ext));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (_name, child_ext) in entries {
        let meta = fs::symlink_metadata(&child_ext)?;
        if is_reparse_or_placeholder(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "refusing to follow or remove symlink/junction/placeholder '{}'",
                    strip_extended_path(&child_ext.to_string_lossy())
                ),
            ));
        }

        if meta.is_dir() {
            remove_tree_bottom_up(&child_ext, outcome)?;
        } else if meta.is_file() {
            let size = meta.len();
            let n_links = query_n_links(&child_ext)?;
            let recheck = fs::symlink_metadata(&child_ext)?;
            if is_reparse_or_placeholder(&recheck) || !recheck.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "file changed to reparse/non-file before removal at '{}'",
                        strip_extended_path(&child_ext.to_string_lossy())
                    ),
                ));
            }
            fs::remove_file(&child_ext)?;
            outcome.removed_files += 1;
            if n_links == 1 {
                outcome.estimated_freed_bytes += size;
            } else {
                outcome.hardlink_shared_skipped_bytes += size;
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unsupported entry type at '{}'",
                    strip_extended_path(&child_ext.to_string_lossy())
                ),
            ));
        }
    }

    let dir_recheck = fs::symlink_metadata(dir_ext)?;
    if is_reparse_or_placeholder(&dir_recheck) || !dir_recheck.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "directory changed to reparse/non-directory before removal at '{}'",
                strip_extended_path(&dir_ext.to_string_lossy())
            ),
        ));
    }
    fs::remove_dir(dir_ext)?;
    outcome.removed_dirs += 1;
    Ok(())
}

fn append_hardlink_warning(warnings: &mut Vec<String>, shared_files: u64) {
    if shared_files > 0 {
        warnings.push(format!(
            "Contains {shared_files} hard-linked file(s) with n_links > 1; removing these links will not immediately free shared bytes."
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_plan_sha256(
    kind: CleanupKind,
    tx_id: Option<&str>,
    path: &str,
    rule_id: Option<&str>,
    file_count: u64,
    dir_count: u64,
    logical_bytes: u64,
    unique_bytes: u64,
    reclaimable_bytes: u64,
    hardlink_shared_files: u64,
    risk_label: &str,
) -> String {
    let kind_str = match kind {
        CleanupKind::RuleBased => "rule_based",
        CleanupKind::TxOriginal => "tx_original",
    };
    let mut hasher = Sha256::new();
    hash_str(&mut hasher, kind_str);
    match tx_id {
        Some(id) => {
            hasher.update([1u8]);
            hash_str(&mut hasher, id);
        }
        None => hasher.update([0u8]),
    }
    hash_str(&mut hasher, path);
    match rule_id {
        Some(id) => {
            hasher.update([1u8]);
            hash_str(&mut hasher, id);
        }
        None => hasher.update([0u8]),
    }
    hasher.update(file_count.to_le_bytes());
    hasher.update(dir_count.to_le_bytes());
    hasher.update(logical_bytes.to_le_bytes());
    hasher.update(unique_bytes.to_le_bytes());
    hasher.update(reclaimable_bytes.to_le_bytes());
    hasher.update(hardlink_shared_files.to_le_bytes());
    hash_str(&mut hasher, risk_label);
    to_hex_lower(&hasher.finalize())
}

fn hash_str(hasher: &mut Sha256, s: &str) {
    hasher.update((s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::StageEvent;
    use tempfile::tempdir;

    fn seed_tree(root: &Path) {
        fs::create_dir_all(root.join("sub").join("deep")).unwrap();
        fs::write(root.join("alpha.bin"), b"1234567890").unwrap(); // 10 B
        fs::write(root.join("sub").join("beta.bin"), b"abcdef").unwrap(); // 6 B
        fs::write(root.join("sub").join("deep").join("gamma.bin"), b"xy").unwrap();
        // 2 B
    }

    fn create_ntfs_junction(link: &Path, target: &Path) -> bool {
        let output = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .output();
        matches!(output, Ok(ref out) if out.status.success()) && link.exists()
    }

    fn sample_tx_record(
        tx_id: &str,
        stage: TxStage,
        source_dir: &Path,
        target_dir: &Path,
        file_count: u64,
        total_bytes: u64,
    ) -> TxRecord {
        TxRecord {
            tx_id: tx_id.to_string(),
            recipe_id: "pip-cache".to_string(),
            plan_sha256: "move-plan-sha".to_string(),
            source_dir: source_dir.to_string_lossy().into_owned(),
            staging_dir: target_dir
                .parent()
                .unwrap_or(target_dir)
                .join(format!(".offload-staging-{tx_id}"))
                .to_string_lossy()
                .into_owned(),
            target_dir: target_dir.to_string_lossy().into_owned(),
            switch_over_key: "PIP_CACHE_DIR".to_string(),
            prior_switch_value: None,
            stage,
            file_count,
            total_bytes,
            history: vec![StageEvent {
                stage,
                unix_seconds: 1,
                detail: "fixture".to_string(),
            }],
        }
    }

    #[test]
    fn hard_blocked_and_unknown_paths_rejected_by_build_cleanup_plan() {
        let dir = tempdir().unwrap();
        let unknown_dir = dir.path().join("unknown_folder");
        seed_tree(&unknown_dir);

        for blocked in [
            r"C:\Windows\Temp",
            r"D:\Windows\Temp",
            r"D:\Windows.old\Users",
            r"C:\Program Files\App",
            r"C:\Program Files (x86)\App",
            r"C:\ProgramW6432\App",
            r"D:\Program Files\App",
            r"C:\PROGRA~1\App",
            r"C:\WINDOW~1\Temp",
            r"D:\System Volume Information",
            r"D:\Recovery",
            r"D:\Boot",
            r"D:\$Recycle.Bin",
            r"C:\",
            r"C:\Users",
            r"C:\Users\alice",
            r"C:\Users\alice\",
            r"\\localhost\C$\Windows",
            r"\\?\unc\127.0.0.1\c$\temp",
            r"\\.\C:\temp",
            r"\\?\globalroot\Device\HarddiskVolume1\Temp",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Temp",
            unknown_dir.to_str().unwrap(),
        ] {
            let err = build_cleanup_plan(blocked).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "expected PermissionDenied for {blocked}, got {err:?}"
            );
        }
    }

    #[test]
    fn wrong_confirm_sha256_rejected_with_zero_deletions() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("clean_me");
        seed_tree(&target);

        let plan = build_cleanup_plan_for_fixture(target.to_str().unwrap()).unwrap();
        let err = execute_cleanup(&plan, "0000badsha256", CleanupPolicy::FixtureAllowed, None)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(target.join("alpha.bin").exists());
        assert!(target.join("sub").join("deep").join("gamma.bin").exists());
    }

    #[test]
    fn live_gated_policy_rejected_with_zero_deletions() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("clean_me");
        seed_tree(&target);

        let plan = build_cleanup_plan_for_fixture(target.to_str().unwrap()).unwrap();
        let err =
            execute_cleanup(&plan, &plan.plan_sha256, CleanupPolicy::LiveGated, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err
            .to_string()
            .contains("Live deletion is disabled until Windows VM verification."));
        assert!(target.join("alpha.bin").exists());
        assert!(target.join("sub").join("deep").join("gamma.bin").exists());
    }

    #[test]
    fn drift_between_preview_and_execute_rejected_with_zero_deletions() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("clean_me");
        seed_tree(&target);

        let plan = build_cleanup_plan_for_fixture(target.to_str().unwrap()).unwrap();
        fs::write(target.join("extra.bin"), b"drift").unwrap();

        let err = execute_cleanup(
            &plan,
            &plan.plan_sha256,
            CleanupPolicy::FixtureAllowed,
            None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(target.join("alpha.bin").exists());
        assert!(target.join("extra.bin").exists());
        assert!(target.join("sub").join("deep").join("gamma.bin").exists());
    }

    #[test]
    fn ntfs_junction_toctou_swap_aborts_and_leaves_canary_untouched() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("clean_me");
        let canary = dir.path().join("canary");
        seed_tree(&target);
        fs::create_dir_all(&canary).unwrap();
        fs::write(canary.join("keep.txt"), b"must-survive").unwrap();

        let plan = build_cleanup_plan_for_fixture(target.to_str().unwrap()).unwrap();

        // Replace `sub` with an NTFS junction pointing to the external canary directory.
        fs::remove_dir_all(target.join("sub")).unwrap();
        let sub_link = target.join("sub");
        if !create_ntfs_junction(&sub_link, &canary) {
            eprintln!("skipping NTFS junction TOCTOU test: mklink /J unavailable");
            return;
        }

        let err = execute_cleanup(
            &plan,
            &plan.plan_sha256,
            CleanupPolicy::FixtureAllowed,
            None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(canary.join("keep.txt")).unwrap(), b"must-survive");
        assert!(target.join("alpha.bin").exists());

        // Also directly verify bottom-up deleter aborts on a junction without touching canary.
        let mut outcome = RemoveOutcome::default();
        let direct_err = remove_tree_bottom_up(&fs_path(&target), &mut outcome).unwrap_err();
        assert_eq!(direct_err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(canary.join("keep.txt")).unwrap(), b"must-survive");
    }

    #[test]
    fn ntfs_hard_link_safety_preserves_sibling_and_excludes_shared_bytes() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("clean_hardlink");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let sibling_file = outside.join("keep_sibling.bin");
        let shared_payload = vec![b'H'; 4096];
        fs::write(&sibling_file, &shared_payload).unwrap();

        let linked_inside = target.join("linked.bin");
        if let Err(err) = fs::hard_link(&sibling_file, &linked_inside) {
            eprintln!("skipping NTFS hard-link cleanup test: hard_link failed ({err})");
            return;
        }

        let unique_inside = target.join("unique.bin");
        fs::write(&unique_inside, b"unique-123").unwrap(); // 10 B

        let plan = build_cleanup_plan_for_fixture(target.to_str().unwrap()).unwrap();
        assert_eq!(plan.file_count, 2);
        assert_eq!(plan.logical_bytes, 4096 + 10);
        assert_eq!(plan.hardlink_shared_files, 1);
        assert_eq!(plan.reclaimable_bytes, 10);

        let res = execute_cleanup(
            &plan,
            &plan.plan_sha256,
            CleanupPolicy::FixtureAllowed,
            None,
        )
        .unwrap();

        assert!(!target.exists());
        assert_eq!(res.removed_files, 2);
        assert_eq!(res.removed_dirs, 1);
        assert_eq!(res.estimated_freed_bytes, 10);
        assert_eq!(res.hardlink_shared_skipped_bytes, 4096);
        assert_eq!(fs::read(&sibling_file).unwrap(), shared_payload);
    }

    #[test]
    fn happy_path_bottom_up_removal_deletes_target_cleanly() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("clean_happy");
        seed_tree(&target);

        let plan = build_cleanup_plan_for_fixture(target.to_str().unwrap()).unwrap();
        assert_eq!(plan.file_count, 3);
        assert_eq!(plan.dir_count, 3);
        assert_eq!(plan.logical_bytes, 18);
        assert_eq!(plan.reclaimable_bytes, 18);

        let res = execute_cleanup(
            &plan,
            &plan.plan_sha256,
            CleanupPolicy::FixtureAllowed,
            None,
        )
        .unwrap();

        assert!(!target.exists());
        assert_eq!(res.removed_files, 3);
        assert_eq!(res.removed_dirs, 3);
        assert_eq!(res.estimated_freed_bytes, 18);
        assert_eq!(res.hardlink_shared_skipped_bytes, 0);
        assert_eq!(res.tx_id, None);
    }

    #[test]
    fn stage7_rejects_non_awaiting_cleanup_stages() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let dst = dir.path().join("dst_pip");
        seed_tree(&src);
        seed_tree(&dst);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        for (idx, stage) in [TxStage::Copying, TxStage::RolledBack, TxStage::Failed]
            .into_iter()
            .enumerate()
        {
            let tx_id = format!("tx-bad-{idx}");
            let rec = sample_tx_record(&tx_id, stage, &src, &dst, 3, 18);
            journal.save(&rec).unwrap();
            let err = build_tx_cleanup_plan(&tx_id, &journal).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn stage7_rejects_missing_or_incomplete_target_dir() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let missing_dst = dir.path().join("missing_dst");
        seed_tree(&src);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let rec_missing = sample_tx_record(
            "tx-missing-dst",
            TxStage::AwaitingCleanupDecision,
            &src,
            &missing_dst,
            3,
            18,
        );
        journal.save(&rec_missing).unwrap();
        let err = build_tx_cleanup_plan("tx-missing-dst", &journal).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        let partial_dst = dir.path().join("partial_dst");
        fs::create_dir_all(&partial_dst).unwrap();
        fs::write(partial_dst.join("alpha.bin"), b"1234567890").unwrap();
        let rec_partial = sample_tx_record(
            "tx-partial-dst",
            TxStage::AwaitingCleanupDecision,
            &src,
            &partial_dst,
            3,
            18,
        );
        journal.save(&rec_partial).unwrap();
        let err_partial = build_tx_cleanup_plan("tx-partial-dst", &journal).unwrap_err();
        assert_eq!(err_partial.kind(), io::ErrorKind::InvalidData);
        assert!(src.join("alpha.bin").exists());
    }

    #[test]
    fn stage7_happy_path_removes_source_preserves_target_and_marks_cleaned_up() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let dst = dir.path().join("dst_pip");
        seed_tree(&src);
        seed_tree(&dst);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let rec = sample_tx_record(
            "tx-stage7-ok",
            TxStage::AwaitingCleanupDecision,
            &src,
            &dst,
            3,
            18,
        );
        journal.save(&rec).unwrap();

        let plan = build_tx_cleanup_plan("tx-stage7-ok", &journal).unwrap();
        assert_eq!(plan.kind, CleanupKind::TxOriginal);
        assert_eq!(plan.tx_id.as_deref(), Some("tx-stage7-ok"));
        assert_eq!(plan.file_count, 3);
        assert_eq!(plan.reclaimable_bytes, 18);

        let res = execute_cleanup(
            &plan,
            &plan.plan_sha256,
            CleanupPolicy::FixtureAllowed,
            Some(&journal),
        )
        .unwrap();

        assert!(!src.exists());
        assert!(dst.join("alpha.bin").exists());
        assert_eq!(
            fs::read(dst.join("sub").join("deep").join("gamma.bin")).unwrap(),
            b"xy"
        );
        assert_eq!(res.removed_files, 3);
        assert_eq!(res.removed_dirs, 3);
        assert_eq!(res.estimated_freed_bytes, 18);
        assert_eq!(res.tx_id.as_deref(), Some("tx-stage7-ok"));

        let updated = journal.load("tx-stage7-ok").unwrap();
        assert_eq!(updated.stage, TxStage::CleanedUp);
        assert!(!updated.stage.is_incomplete());
        assert!(!updated.stage.is_reversible());
        assert_eq!(updated.history.last().unwrap().stage, TxStage::CleanedUp);
    }
}
