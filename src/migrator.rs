#![forbid(unsafe_code)]

//! Staged, verified, reversible migration engine (Milestone 4).
//!
//! Original directories are NEVER deleted in Milestone 4. Every move stops at
//! [`TxStage::AwaitingCleanupDecision`] so confirmed cleanup remains deferred
//! to Milestone 5.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::journal::{Journal, TxRecord, TxStage};
use crate::recipe::{EnvVarName, KnownFolderName, Recipe, SwitchOverOp};
use crate::rules::{normalize_for_match, ActionKind, Classifier, RISK_LABELS};
use crate::scanner::{scan_path, strip_extended_path, to_extended_path, ScanOptions};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

const COPY_BUF_SIZE: usize = 64 * 1024;

static TX_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TargetDriveInfo {
    pub mount: String,
    pub filesystem: Option<String>,
    pub is_removable: bool,
    pub free_bytes: u64,
}

pub trait PlatformAdapter {
    fn supports_live_switch_over(&self) -> bool {
        true
    }
    fn default_source_dir(&self, recipe: &Recipe) -> Option<String>;
    fn running_processes(&self, process_names: &[String]) -> io::Result<Vec<String>>;
    fn target_drive_info(&self, target_dir: &str) -> io::Result<TargetDriveInfo>;
    fn read_switch_target(&self, op: SwitchOverOp) -> io::Result<Option<String>>;
    fn apply_switch_target(&self, op: SwitchOverOp, new_target: Option<&str>) -> io::Result<()>;
}

/// Safe host adapter used for dry-run previews and read-only checks.
/// Refuses live OS switch-over mutations until validated in a disposable Windows VM.
pub struct PreviewSystemAdapter;

impl PlatformAdapter for PreviewSystemAdapter {
    fn supports_live_switch_over(&self) -> bool {
        false
    }

    fn default_source_dir(&self, recipe: &Recipe) -> Option<String> {
        let profile = std::env::var("USERPROFILE").ok()?;
        if profile.trim().is_empty() {
            return None;
        }
        Some(
            Path::new(&profile)
                .join(&recipe.detect.default_relative_path)
                .to_string_lossy()
                .into_owned(),
        )
    }

    fn running_processes(&self, _process_names: &[String]) -> io::Result<Vec<String>> {
        // Live process enumeration requires the Win32 VM verification phase before
        // enabling live switch-over mutations.
        Ok(Vec::new())
    }

    fn target_drive_info(&self, target_dir: &str) -> io::Result<TargetDriveInfo> {
        let abs = absolutize_clean(target_dir)?;
        let bytes = abs.as_bytes();
        if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cannot determine drive letter for target path '{target_dir}'"),
            ));
        }
        let drive_mount = format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
        let found = crate::drives::list_drives()
            .into_iter()
            .find(|d| d.mount.eq_ignore_ascii_case(&drive_mount))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("target drive {drive_mount} not found"),
                )
            })?;
        if let Some(err) = found.error {
            return Err(io::Error::other(format!(
                "failed to probe drive {drive_mount}: {err}"
            )));
        }
        let free_bytes = found.free_bytes.ok_or_else(|| {
            io::Error::other(format!("free space unavailable for drive {drive_mount}"))
        })?;
        Ok(TargetDriveInfo {
            mount: found.mount,
            filesystem: found.filesystem,
            is_removable: found.drive_type.eq_ignore_ascii_case("removable"),
            free_bytes,
        })
    }

    fn read_switch_target(&self, op: SwitchOverOp) -> io::Result<Option<String>> {
        match op {
            SwitchOverOp::EnvVar { name } => match std::env::var(name.as_str()) {
                Ok(val) => Ok(Some(val)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(std::env::VarError::NotUnicode(_)) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("environment variable {} is not valid UTF-8", name.as_str()),
                )),
            },
            SwitchOverOp::KnownFolder { .. } => Ok(None),
        }
    }

    fn apply_switch_target(&self, _op: SwitchOverOp, _new_target: Option<&str>) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Live OS switch-over is disabled until Windows VM verification (use dry-run preview or FixtureAdapter tests).",
        ))
    }
}

/// Opt-in live Windows OS adapter (compiled only with `--features live-os`).
/// Uses `HKCU\Environment`, `SHGetKnownFolderPath`/`SHSetKnownFolderPath`, and ToolHelp.
#[cfg(all(windows, feature = "live-os"))]
pub struct LiveWindowsAdapter;

#[cfg(all(windows, feature = "live-os"))]
impl PlatformAdapter for LiveWindowsAdapter {
    fn supports_live_switch_over(&self) -> bool {
        true
    }

    fn default_source_dir(&self, recipe: &Recipe) -> Option<String> {
        match recipe.switch_over {
            SwitchOverOp::KnownFolder {
                folder: crate::recipe::KnownFolderName::Downloads,
            } => crate::win32::live_os::get_known_folder_downloads().ok(),
            SwitchOverOp::EnvVar { .. } => {
                let profile = std::env::var("USERPROFILE").ok()?;
                Some(
                    Path::new(&profile)
                        .join(&recipe.detect.default_relative_path)
                        .to_string_lossy()
                        .into_owned(),
                )
            }
        }
    }

    fn running_processes(&self, process_names: &[String]) -> io::Result<Vec<String>> {
        crate::win32::live_os::running_processes_matching(process_names)
    }

    fn target_drive_info(&self, target_dir: &str) -> io::Result<TargetDriveInfo> {
        PreviewSystemAdapter.target_drive_info(target_dir)
    }

    fn read_switch_target(&self, op: SwitchOverOp) -> io::Result<Option<String>> {
        match op {
            SwitchOverOp::EnvVar { name } => {
                crate::win32::live_os::read_user_env_var(name.as_str())
            }
            SwitchOverOp::KnownFolder {
                folder: crate::recipe::KnownFolderName::Downloads,
            } => crate::win32::live_os::get_known_folder_downloads().map(Some),
        }
    }

    fn apply_switch_target(&self, op: SwitchOverOp, new_target: Option<&str>) -> io::Result<()> {
        match op {
            SwitchOverOp::EnvVar { name } => match new_target {
                Some(val) => crate::win32::live_os::set_user_env_var(name.as_str(), val),
                None => crate::win32::live_os::delete_user_env_var(name.as_str()),
            },
            SwitchOverOp::KnownFolder {
                folder: crate::recipe::KnownFolderName::Downloads,
            } => {
                let target = new_target.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "FOLDERID_Downloads requires an explicit target path",
                    )
                })?;
                crate::win32::live_os::set_known_folder_downloads(target)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MovePlan {
    pub tx_id: String,
    pub recipe_id: String,
    pub risk_label: String,
    pub source_dir: String,
    pub staging_dir: String,
    pub target_dir: String,
    pub switch_over_key: String,
    pub prior_switch_value: Option<String>,
    pub file_count: u64,
    pub unique_bytes: u64,
    pub required_free_bytes: u64,
    pub target_free_bytes: u64,
    pub requires_elevation: bool,
    pub plan_sha256: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectFault {
    None,
    DuringCopy,
    CorruptStagingBeforeVerify,
    DuringSwitchOver,
    FailTestStage,
}

/// Builds and validates a deterministic preflight plan without mutating disk or OS state.
pub fn build_plan(
    recipe: &Recipe,
    source_override: Option<&str>,
    target_dir: &str,
    adapter: &dyn PlatformAdapter,
) -> io::Result<MovePlan> {
    validate_recipe_for_move(recipe)?;

    let source_raw = match source_override {
        Some(s) => {
            if s.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "source_dir must not be empty",
                ));
            }
            s.to_string()
        }
        None => adapter.default_source_dir(recipe).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "could not determine default source directory for recipe '{}'",
                    recipe.metadata.id
                ),
            )
        })?,
    };
    if target_dir.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target_dir must not be empty",
        ));
    }

    let source_dir = absolutize_clean(&source_raw)?;
    let target_dir = absolutize_clean(target_dir)?;

    let classifier = Classifier::from_env();
    ensure_not_protected(&classifier, &source_dir, "source")?;
    ensure_not_protected(&classifier, &target_dir, "target")?;

    if paths_overlap(&source_dir, &target_dir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "source_dir '{source_dir}' and target_dir '{target_dir}' must not be equal or nested"
            ),
        ));
    }

    ensure_no_reparse_ancestors(&source_dir, "source_dir")?;
    ensure_no_reparse_ancestors(&target_dir, "target_dir")?;
    ensure_real_directory(&source_dir, "source_dir")?;

    let scan = scan_path(
        &source_dir,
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
                "source_dir '{source_dir}' had {} scan errors; aborting preflight",
                scan.error_count
            ),
        ));
    }
    if scan.junction_count > 0
        || scan.symlink_count > 0
        || scan.other_reparse_count > 0
        || scan.cloud_placeholder_count > 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "source_dir '{source_dir}' contains unsupported entries (junctions={}, symlinks={}, other_reparse={}, cloud_placeholders={})",
                scan.junction_count,
                scan.symlink_count,
                scan.other_reparse_count,
                scan.cloud_placeholder_count
            ),
        ));
    }

    ensure_target_ready(&target_dir)?;

    let target_parent = Path::new(&target_dir).parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target_dir '{target_dir}' has no parent directory for sibling staging"),
        )
    })?;
    if target_parent.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target_dir '{target_dir}' has no parent directory for sibling staging"),
        ));
    }

    let drive_info = adapter.target_drive_info(&target_dir)?;
    let is_ntfs = drive_info
        .filesystem
        .as_deref()
        .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"));
    if !is_ntfs {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "target drive '{}' filesystem {:?} is not NTFS",
                drive_info.mount, drive_info.filesystem
            ),
        ));
    }
    if drive_info.is_removable && !recipe.preflight.allow_removable {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "target drive '{}' is removable and recipe '{}' disallows removable targets",
                drive_info.mount, recipe.metadata.id
            ),
        ));
    }

    let required_free_bytes = compute_required_free_bytes(
        scan.logical_bytes,
        recipe.preflight.space_multiplier,
        recipe.preflight.extra_bytes,
    )?;
    if drive_info.free_bytes < required_free_bytes {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            format!(
                "insufficient free space on '{}': {} free, {} required",
                drive_info.mount, drive_info.free_bytes, required_free_bytes
            ),
        ));
    }

    let running = adapter.running_processes(&recipe.detect.process_names)?;
    if !running.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!(
                "close running application processes before moving: {}",
                running.join(", ")
            ),
        ));
    }

    let tx_id = generate_tx_id(&recipe.metadata.id, &source_dir, &target_dir);
    let staging_dir = target_parent
        .join(format!(".offload-staging-{tx_id}"))
        .to_string_lossy()
        .into_owned();
    if fs::symlink_metadata(fs_path(&staging_dir)).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("staging directory '{staging_dir}' already exists"),
        ));
    }

    let switch_over_key = switch_over_key_str(recipe.switch_over).to_string();
    let prior_switch_value = adapter.read_switch_target(recipe.switch_over)?;
    let plan_sha256 = compute_plan_sha256(
        &recipe.metadata.id,
        &source_dir,
        &target_dir,
        &switch_over_key,
        prior_switch_value.as_deref(),
        scan.file_count,
        scan.unique_bytes,
        recipe.metadata.requires_elevation,
    );

    let mut notes = vec![
        format!(
            "Original directory '{}' will be preserved (Milestone 4 never deletes originals).",
            source_dir
        ),
        format!(
            "Staging directory '{}' sits on the same volume as target.",
            staging_dir
        ),
    ];
    if scan.hardlink_duplicate_count > 0 {
        notes.push(format!(
            "Source contains {} hard-link duplicates ({} bytes saved).",
            scan.hardlink_duplicate_count, scan.hardlink_saved_bytes
        ));
    }

    Ok(MovePlan {
        tx_id,
        recipe_id: recipe.metadata.id.clone(),
        risk_label: recipe.metadata.risk_label.clone(),
        source_dir,
        staging_dir,
        target_dir,
        switch_over_key,
        prior_switch_value,
        file_count: scan.file_count,
        unique_bytes: scan.unique_bytes,
        required_free_bytes,
        target_free_bytes: drive_info.free_bytes,
        requires_elevation: recipe.metadata.requires_elevation,
        plan_sha256,
        notes,
    })
}

/// Executes a confirmed [`MovePlan`] without fault injection.
pub fn execute_move(
    recipe: &Recipe,
    plan: &MovePlan,
    confirm_sha256: &str,
    journal: &Journal,
    adapter: &dyn PlatformAdapter,
) -> io::Result<TxRecord> {
    execute_move_with_fault(
        recipe,
        plan,
        confirm_sha256,
        journal,
        adapter,
        InjectFault::None,
    )
}

/// Executes a confirmed [`MovePlan`] with optional fault injection for safety testing.
pub fn execute_move_with_fault(
    recipe: &Recipe,
    plan: &MovePlan,
    confirm_sha256: &str,
    journal: &Journal,
    adapter: &dyn PlatformAdapter,
    fault: InjectFault,
) -> io::Result<TxRecord> {
    if !adapter.supports_live_switch_over() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "adapter does not support live switch-over; aborting without side effects",
        ));
    }

    // 1. Fail closed before touching disk or journal if confirmation does not match.
    let expected_sha256 = compute_plan_sha256(
        &plan.recipe_id,
        &plan.source_dir,
        &plan.target_dir,
        &plan.switch_over_key,
        plan.prior_switch_value.as_deref(),
        plan.file_count,
        plan.unique_bytes,
        plan.requires_elevation,
    );
    if confirm_sha256 != plan.plan_sha256 || plan.plan_sha256 != expected_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "plan confirmation SHA-256 mismatch; aborting without side effects",
        ));
    }

    validate_recipe_for_move(recipe)?;
    if recipe.metadata.id != plan.recipe_id
        || switch_over_key_str(recipe.switch_over) != plan.switch_over_key
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MovePlan does not match provided Recipe",
        ));
    }

    // 2. TOCTOU guard: re-verify protected paths, overlap, target readiness, and processes.
    let classifier = Classifier::from_env();
    ensure_not_protected(&classifier, &plan.source_dir, "source")?;
    ensure_not_protected(&classifier, &plan.staging_dir, "staging")?;
    ensure_not_protected(&classifier, &plan.target_dir, "target")?;
    if paths_overlap(&plan.source_dir, &plan.target_dir)
        || paths_overlap(&plan.source_dir, &plan.staging_dir)
        || paths_overlap(&plan.target_dir, &plan.staging_dir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source, staging, and target paths must not overlap",
        ));
    }
    ensure_no_reparse_ancestors(&plan.source_dir, "source_dir")?;
    ensure_no_reparse_ancestors(&plan.target_dir, "target_dir")?;
    ensure_real_directory(&plan.source_dir, "source_dir")?;
    ensure_target_ready(&plan.target_dir)?;
    if fs::symlink_metadata(fs_path(&plan.staging_dir)).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("staging_dir '{}' already exists", plan.staging_dir),
        ));
    }
    let running = adapter.running_processes(&recipe.detect.process_names)?;
    if !running.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!("application running: {}", running.join(", ")),
        ));
    }

    let mut record = TxRecord {
        tx_id: plan.tx_id.clone(),
        recipe_id: plan.recipe_id.clone(),
        plan_sha256: plan.plan_sha256.clone(),
        source_dir: plan.source_dir.clone(),
        staging_dir: plan.staging_dir.clone(),
        target_dir: plan.target_dir.clone(),
        switch_over_key: plan.switch_over_key.clone(),
        prior_switch_value: plan.prior_switch_value.clone(),
        stage: TxStage::Detected,
        file_count: plan.file_count,
        total_bytes: plan.unique_bytes,
        history: Vec::new(),
    };

    journal.record_stage(
        &mut record,
        TxStage::Detected,
        format!("Detected {} ({} files)", plan.source_dir, plan.file_count),
    )?;
    journal.record_stage(
        &mut record,
        TxStage::PreflightPassed,
        format!("Preflight verified for target {}", plan.target_dir),
    )?;

    // 3. Copy stage.
    journal.record_stage(
        &mut record,
        TxStage::Copying,
        format!("Copying '{}' to '{}'", plan.source_dir, plan.staging_dir),
    )?;

    let copy_manifest = match copy_dir_to_staging(&plan.source_dir, &plan.staging_dir, fault) {
        Ok(m) => m,
        Err(err) => {
            journal.record_stage(&mut record, TxStage::Failed, format!("Copy failed: {err}"))?;
            return Err(err);
        }
    };

    journal.record_stage(
        &mut record,
        TxStage::CopiedToStaging,
        format!("Copied {} files to staging", copy_manifest.len()),
    )?;

    // 4. Verify stage (independent full SHA-256 walk of both source and staging).
    if fault == InjectFault::CorruptStagingBeforeVerify {
        corrupt_staging_for_test(&plan.staging_dir)?;
    }

    if let Err(err) = verify_source_and_staging(&plan.source_dir, &plan.staging_dir, &copy_manifest)
    {
        journal.record_stage(
            &mut record,
            TxStage::Failed,
            format!("Verification failed: {err}"),
        )?;
        return Err(err);
    }

    journal.record_stage(
        &mut record,
        TxStage::Verified,
        format!("SHA-256 verified {} files", copy_manifest.len()),
    )?;

    // 5. Switch-over stage: capture live prior value BEFORE mutating switch target.
    record.prior_switch_value = adapter.read_switch_target(recipe.switch_over)?;
    let detail = format!(
        "Switching {} to '{}'",
        record.switch_over_key, plan.target_dir
    );
    journal.record_stage(&mut record, TxStage::SwitchingOver, detail)?;

    if let Err(err) = perform_switch_over(recipe, plan, adapter, fault) {
        rollback_and_record(journal, &mut record, recipe, adapter, "Switch-over", &err)?;
        return Err(err);
    }

    let detail = format!(
        "Switched {} to '{}'",
        record.switch_over_key, plan.target_dir
    );
    journal.record_stage(&mut record, TxStage::SwitchedOver, detail)?;

    // 6. Test stage.
    if let Err(err) = verify_live_target(recipe, plan, adapter, fault) {
        rollback_and_record(journal, &mut record, recipe, adapter, "Test stage", &err)?;
        return Err(err);
    }

    let detail = format!(
        "Confirmed {} points to '{}'",
        record.switch_over_key, plan.target_dir
    );
    journal.record_stage(&mut record, TxStage::Tested, detail)?;

    // 7. Offer cleanup decision (Milestone 4 preserves original unconditionally).
    journal.record_stage(
        &mut record,
        TxStage::AwaitingCleanupDecision,
        "Original preserved; confirmed removal deferred to Milestone 5.",
    )?;

    Ok(record)
}

/// Restores the prior switch-over target recorded in `journal` without deleting any files.
pub fn undo_move(
    tx_id: &str,
    journal: &Journal,
    adapter: &dyn PlatformAdapter,
) -> io::Result<TxRecord> {
    let mut record = journal.load(tx_id)?;
    if !record.stage.is_reversible() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "transaction '{}' in stage {:?} is not reversible",
                record.tx_id, record.stage
            ),
        ));
    }

    let op = parse_switch_over_key(&record.switch_over_key)?;
    adapter.apply_switch_target(op, record.prior_switch_value.as_deref())?;

    let detail = format!(
        "Restored {} to {:?}; original and target files preserved.",
        record.switch_over_key, record.prior_switch_value
    );
    journal.record_stage(&mut record, TxStage::RolledBack, detail)?;

    Ok(record)
}

fn validate_recipe_for_move(recipe: &Recipe) -> io::Result<()> {
    if !RISK_LABELS.contains(&recipe.metadata.risk_label.as_str()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid risk_label '{}'", recipe.metadata.risk_label),
        ));
    }
    if matches!(
        recipe.metadata.risk_label.as_str(),
        "unknown" | "do not touch"
    ) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "recipe '{}' has non-movable risk_label '{}'",
                recipe.metadata.id, recipe.metadata.risk_label
            ),
        ));
    }
    if recipe.verify.algorithm != "sha256" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported verify algorithm '{}'", recipe.verify.algorithm),
        ));
    }
    if !recipe.undo.restore_switch_over || !recipe.undo.preserve_original {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "recipe undo policy must preserve original and allow restoring switch-over",
        ));
    }
    Ok(())
}

fn ensure_not_protected(classifier: &Classifier, path: &str, role: &str) -> io::Result<()> {
    let cls = classifier.classify(path);
    if cls.action_kind == ActionKind::Protected
        || matches!(cls.rule_id, Some("os-windows-root" | "os-program-files"))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{role} path '{path}' is protected ({})",
                cls.rule_id.unwrap_or("protected")
            ),
        ));
    }
    Ok(())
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

fn absolutize_clean(path: &str) -> io::Result<String> {
    let stripped = strip_extended_path(path.trim());
    if stripped.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must not be empty",
        ));
    }
    let abs = std::path::absolute(Path::new(&stripped))?;
    let mut s = abs.to_string_lossy().into_owned();
    // Trim trailing separator unless this is a drive root like `C:\`.
    while s.len() > 3 && (s.ends_with('\\') || s.ends_with('/')) {
        s.pop();
    }
    Ok(s)
}

fn is_reparse_or_placeholder(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        const REPARSE_OR_CLOUD: u32 = crate::scanner::FILE_ATTRIBUTE_REPARSE_POINT
            | crate::scanner::FILE_ATTRIBUTE_OFFLINE
            | crate::scanner::FILE_ATTRIBUTE_RECALL_ON_OPEN
            | crate::scanner::FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        if (meta.file_attributes() & REPARSE_OR_CLOUD) != 0 {
            return true;
        }
    }
    false
}

fn rollback_and_record(
    journal: &Journal,
    record: &mut TxRecord,
    recipe: &Recipe,
    adapter: &dyn PlatformAdapter,
    stage_label: &str,
    cause: &io::Error,
) -> io::Result<()> {
    match adapter.apply_switch_target(recipe.switch_over, record.prior_switch_value.as_deref()) {
        Ok(()) => journal.record_stage(
            record,
            TxStage::RolledBack,
            format!("{stage_label} failed and rolled back: {cause}"),
        ),
        Err(rb_err) => journal.record_stage(
            record,
            TxStage::Failed,
            format!("{stage_label} failed ({cause}); rollback failed: {rb_err}"),
        ),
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

fn ensure_target_ready(target_dir: &str) -> io::Result<()> {
    let target_ext = fs_path(target_dir);
    match fs::symlink_metadata(&target_ext) {
        Ok(meta) => {
            if is_reparse_or_placeholder(&meta) || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "target_dir '{target_dir}' already exists and is not an empty directory"
                    ),
                ));
            }
            if fs::read_dir(&target_ext)?.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("target_dir '{target_dir}' already exists and is not empty"),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn compute_required_free_bytes(
    unique_bytes: u64,
    space_multiplier: f64,
    extra_bytes: u64,
) -> io::Result<u64> {
    if !space_multiplier.is_finite() || space_multiplier < 1.0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid space_multiplier: {space_multiplier}"),
        ));
    }
    let scaled = (unique_bytes as f64 * space_multiplier).ceil();
    if !scaled.is_finite() || scaled < 0.0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "space requirement overflowed",
        ));
    }
    let base = if scaled >= u64::MAX as f64 {
        u64::MAX
    } else {
        scaled as u64
    };
    Ok(base.saturating_add(extra_bytes))
}

fn switch_over_key_str(op: SwitchOverOp) -> &'static str {
    match op {
        SwitchOverOp::EnvVar { name } => name.as_str(),
        SwitchOverOp::KnownFolder { folder } => folder.as_str(),
    }
}

fn parse_switch_over_key(key: &str) -> io::Result<SwitchOverOp> {
    match key {
        "PIP_CACHE_DIR" => Ok(SwitchOverOp::EnvVar {
            name: EnvVarName::PipCacheDir,
        }),
        "OLLAMA_MODELS" => Ok(SwitchOverOp::EnvVar {
            name: EnvVarName::OllamaModels,
        }),
        "FOLDERID_Downloads" => Ok(SwitchOverOp::KnownFolder {
            folder: KnownFolderName::Downloads,
        }),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported switch_over_key '{key}'"),
        )),
    }
}

fn generate_tx_id(recipe_id: &str, source_dir: &str, target_dir: &str) -> String {
    let secs = Journal::now_unix_seconds();
    let seq = TX_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(secs.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(recipe_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(source_dir.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_dir.as_bytes());
    let digest = hasher.finalize();
    let hex = to_hex_lower(&digest);
    format!("tx-{secs}-{}", &hex[..12])
}

#[allow(clippy::too_many_arguments)]
fn compute_plan_sha256(
    recipe_id: &str,
    source_dir: &str,
    target_dir: &str,
    switch_over_key: &str,
    prior_switch_value: Option<&str>,
    file_count: u64,
    unique_bytes: u64,
    requires_elevation: bool,
) -> String {
    let mut hasher = Sha256::new();
    for field in [recipe_id, source_dir, target_dir, switch_over_key] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    match prior_switch_value {
        Some(val) => {
            hasher.update([1u8]);
            hasher.update((val.len() as u64).to_le_bytes());
            hasher.update(val.as_bytes());
        }
        None => hasher.update([0u8]),
    }
    hasher.update(file_count.to_le_bytes());
    hasher.update(unique_bytes.to_le_bytes());
    hasher.update([u8::from(requires_elevation)]);
    to_hex_lower(&hasher.finalize())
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

type FileManifest = BTreeMap<String, (u64, String)>;

fn copy_dir_to_staging(
    source_dir: &str,
    staging_dir: &str,
    fault: InjectFault,
) -> io::Result<FileManifest> {
    ensure_real_directory(source_dir, "source_dir")?;
    let staging_ext = fs_path(staging_dir);
    fs::create_dir_all(&staging_ext)?;

    let mut manifest = FileManifest::new();
    let mut stack: Vec<(PathBuf, PathBuf, String)> =
        vec![(fs_path(source_dir), staging_ext, String::new())];
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut copied_any_file = false;

    while let Some((cur_src_dir, cur_dst_dir, rel_dir)) = stack.pop() {
        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&cur_src_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            entries.push((name, fs_path(entry.path())));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, src_path) in entries {
            let meta = fs::symlink_metadata(&src_path)?;
            if is_reparse_or_placeholder(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to follow symlink, junction, or placeholder at '{}'",
                        src_path.display()
                    ),
                ));
            }
            let rel_path = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let dst_path = cur_dst_dir.join(&name);

            if meta.is_dir() {
                fs::create_dir_all(&dst_path)?;
                stack.push((src_path, dst_path, rel_path));
            } else if meta.is_file() {
                let (size, sha256) = copy_single_file(
                    &src_path,
                    &dst_path,
                    &mut buf,
                    fault == InjectFault::DuringCopy && !copied_any_file,
                )?;
                copied_any_file = true;
                manifest.insert(rel_path, (size, sha256));
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported file type at '{}'", src_path.display()),
                ));
            }
        }
    }

    if fault == InjectFault::DuringCopy {
        return Err(io::Error::other("injected fault during copy"));
    }

    Ok(manifest)
}

fn copy_single_file(
    src: &Path,
    dst: &Path,
    buf: &mut [u8],
    abort_mid_copy: bool,
) -> io::Result<(u64, String)> {
    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;

    loop {
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        let chunk_end = if abort_mid_copy && n > 1 { n / 2 } else { n };
        writer.write_all(&buf[..chunk_end])?;
        if abort_mid_copy {
            writer.sync_all()?;
            return Err(io::Error::other("injected fault mid-copy"));
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }

    writer.sync_all()?;
    Ok((total, to_hex_lower(&hasher.finalize())))
}

fn build_manifest(root_dir: &str) -> io::Result<FileManifest> {
    ensure_real_directory(root_dir, "directory")?;
    let mut manifest = FileManifest::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(fs_path(root_dir), String::new())];
    let mut buf = vec![0u8; COPY_BUF_SIZE];

    while let Some((cur_dir, rel_dir)) = stack.pop() {
        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&cur_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            entries.push((name, fs_path(entry.path())));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in entries {
            let meta = fs::symlink_metadata(&path)?;
            if is_reparse_or_placeholder(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "encountered symlink, junction, or placeholder during verify at '{}'",
                        path.display()
                    ),
                ));
            }
            let rel_path = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };

            if meta.is_dir() {
                stack.push((path, rel_path));
            } else if meta.is_file() {
                let (size, sha256) = hash_single_file(&path, &mut buf)?;
                manifest.insert(rel_path, (size, sha256));
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unsupported file type during verify at '{}'",
                        path.display()
                    ),
                ));
            }
        }
    }

    Ok(manifest)
}

fn hash_single_file(path: &Path, buf: &mut [u8]) -> io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    loop {
        let n = file.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, to_hex_lower(&hasher.finalize())))
}

fn verify_source_and_staging(
    source_dir: &str,
    staging_dir: &str,
    copy_manifest: &FileManifest,
) -> io::Result<()> {
    let source_manifest = build_manifest(source_dir)?;
    let staging_manifest = build_manifest(staging_dir)?;

    if &source_manifest != copy_manifest {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source directory changed between copy and verify",
        ));
    }
    if source_manifest != staging_manifest {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SHA-256 manifest mismatch between source and staging",
        ));
    }
    Ok(())
}

fn corrupt_staging_for_test(staging_dir: &str) -> io::Result<()> {
    let mut stack = vec![fs_path(staging_dir)];
    while let Some(dir) = stack.pop() {
        let mut paths: Vec<PathBuf> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|entry| fs_path(entry.path())))
            .collect();
        paths.sort();
        for p in paths {
            let meta = fs::symlink_metadata(&p)?;
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                let mut f = fs::OpenOptions::new().read(true).write(true).open(&p)?;
                let mut first = [0u8; 1];
                if f.read(&mut first)? == 1 {
                    first[0] ^= 0xff;
                    f.seek(SeekFrom::Start(0))?;
                    f.write_all(&first)?;
                } else {
                    f.write_all(b"x")?;
                }
                f.sync_all()?;
                return Ok(());
            }
        }
    }
    fs::write(fs_path(Path::new(staging_dir).join(".corrupted")), b"1")
}

fn perform_switch_over(
    recipe: &Recipe,
    plan: &MovePlan,
    adapter: &dyn PlatformAdapter,
    fault: InjectFault,
) -> io::Result<()> {
    let target_ext = fs_path(&plan.target_dir);
    let staging_ext = fs_path(&plan.staging_dir);
    // Remove an empty pre-existing target directory so same-volume rename succeeds atomically.
    let mut removed_empty_target = false;
    if let Ok(meta) = fs::symlink_metadata(&target_ext) {
        if is_reparse_or_placeholder(&meta) || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("target_dir '{}' is not an empty directory", plan.target_dir),
            ));
        }
        fs::remove_dir(&target_ext)?;
        removed_empty_target = true;
    }

    if let Err(err) = fs::rename(&staging_ext, &target_ext) {
        if removed_empty_target {
            let _ = fs::create_dir(&target_ext);
        }
        return Err(err);
    }

    if fault == InjectFault::DuringSwitchOver {
        return Err(io::Error::other("injected fault during switch-over"));
    }

    adapter.apply_switch_target(recipe.switch_over, Some(&plan.target_dir))
}

fn verify_live_target(
    recipe: &Recipe,
    plan: &MovePlan,
    adapter: &dyn PlatformAdapter,
    fault: InjectFault,
) -> io::Result<()> {
    if fault == InjectFault::FailTestStage {
        return Err(io::Error::other("injected fault during test stage"));
    }

    let current = adapter
        .read_switch_target(recipe.switch_over)?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "switch target {} is unset after switch-over",
                    plan.switch_over_key
                ),
            )
        })?;
    if normalize_for_match(&current) != normalize_for_match(&plan.target_dir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "switch target {} resolved to '{current}', expected '{}'",
                plan.switch_over_key, plan.target_dir
            ),
        ));
    }

    ensure_real_directory(&plan.target_dir, "target_dir")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipe::find_bundled_recipe;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use tempfile::tempdir;

    struct FixtureAdapter {
        default_source: Option<String>,
        running: Vec<String>,
        drive_info: TargetDriveInfo,
        switch_targets: RefCell<HashMap<String, String>>,
        apply_calls: RefCell<usize>,
        fail_when_target_eq: Option<String>,
    }

    impl FixtureAdapter {
        fn new(default_source: Option<String>, free_bytes: u64) -> Self {
            Self {
                default_source,
                running: Vec::new(),
                drive_info: TargetDriveInfo {
                    mount: "D:\\".to_string(),
                    filesystem: Some("NTFS".to_string()),
                    is_removable: false,
                    free_bytes,
                },
                switch_targets: RefCell::new(HashMap::new()),
                apply_calls: RefCell::new(0),
                fail_when_target_eq: None,
            }
        }

        fn set_switch(&self, key: &str, val: &str) {
            self.switch_targets
                .borrow_mut()
                .insert(key.to_string(), val.to_string());
        }

        fn get_switch(&self, key: &str) -> Option<String> {
            self.switch_targets.borrow().get(key).cloned()
        }

        fn apply_count(&self) -> usize {
            *self.apply_calls.borrow()
        }
    }

    impl PlatformAdapter for FixtureAdapter {
        fn default_source_dir(&self, _recipe: &Recipe) -> Option<String> {
            self.default_source.clone()
        }

        fn running_processes(&self, process_names: &[String]) -> io::Result<Vec<String>> {
            Ok(self
                .running
                .iter()
                .filter(|p| {
                    process_names
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(p.as_str()))
                })
                .cloned()
                .collect())
        }

        fn target_drive_info(&self, _target_dir: &str) -> io::Result<TargetDriveInfo> {
            Ok(self.drive_info.clone())
        }

        fn read_switch_target(&self, op: SwitchOverOp) -> io::Result<Option<String>> {
            let key = switch_over_key_str(op);
            Ok(self.switch_targets.borrow().get(key).cloned())
        }

        fn apply_switch_target(
            &self,
            op: SwitchOverOp,
            new_target: Option<&str>,
        ) -> io::Result<()> {
            *self.apply_calls.borrow_mut() += 1;
            if let Some(bad) = &self.fail_when_target_eq {
                if new_target == Some(bad.as_str()) {
                    return Err(io::Error::other("simulated rollback failure"));
                }
            }
            let key = switch_over_key_str(op).to_string();
            let mut map = self.switch_targets.borrow_mut();
            match new_target {
                Some(v) => {
                    map.insert(key, v.to_string());
                }
                None => {
                    map.remove(&key);
                }
            }
            Ok(())
        }
    }

    fn pip_recipe() -> Recipe {
        find_bundled_recipe("pip-cache").expect("bundled pip-cache recipe")
    }

    fn seed_source_tree(src: &Path) {
        fs::create_dir_all(src.join("wheels").join("nested")).unwrap();
        fs::write(src.join("wheels").join("pkg-1.whl"), b"wheel-payload-alpha").unwrap();
        fs::write(
            src.join("wheels").join("nested").join("meta.json"),
            br#"{"ok":true}"#,
        )
        .unwrap();
        fs::write(src.join("empty.bin"), b"").unwrap();
    }

    #[test]
    fn happy_path_seven_stage_move_preserves_original_and_verifies_bytes() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target").join("pip_cache");
        seed_source_tree(&src);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let recipe = pip_recipe();
        let adapter = FixtureAdapter::new(
            Some(src.to_string_lossy().into_owned()),
            10 * 1024 * 1024 * 1024,
        );
        adapter.set_switch("PIP_CACHE_DIR", r"C:\old\pip-cache");

        let plan = build_plan(&recipe, None, target.to_str().unwrap(), &adapter).unwrap();
        assert_eq!(plan.file_count, 3);
        assert_eq!(
            plan.prior_switch_value.as_deref(),
            Some(r"C:\old\pip-cache")
        );

        let record = execute_move(&recipe, &plan, &plan.plan_sha256, &journal, &adapter).unwrap();
        assert_eq!(record.stage, TxStage::AwaitingCleanupDecision);

        let stages: Vec<TxStage> = record.history.iter().map(|e| e.stage).collect();
        assert_eq!(
            stages,
            vec![
                TxStage::Detected,
                TxStage::PreflightPassed,
                TxStage::Copying,
                TxStage::CopiedToStaging,
                TxStage::Verified,
                TxStage::SwitchingOver,
                TxStage::SwitchedOver,
                TxStage::Tested,
                TxStage::AwaitingCleanupDecision,
            ]
        );

        let loaded = journal.load(&record.tx_id).unwrap();
        assert_eq!(loaded, record);
        assert!(!Path::new(&plan.staging_dir).exists());

        // Original preserved intact.
        assert_eq!(
            fs::read(src.join("wheels").join("pkg-1.whl")).unwrap(),
            b"wheel-payload-alpha"
        );
        // Target bytes identical.
        assert_eq!(
            fs::read(target.join("wheels").join("pkg-1.whl")).unwrap(),
            b"wheel-payload-alpha"
        );
        assert_eq!(
            fs::read(target.join("wheels").join("nested").join("meta.json")).unwrap(),
            br#"{"ok":true}"#
        );
        assert_eq!(fs::read(target.join("empty.bin")).unwrap(), b"");
        assert_eq!(
            adapter.get_switch("PIP_CACHE_DIR").as_deref(),
            Some(plan.target_dir.as_str())
        );
    }

    #[test]
    fn wrong_confirm_sha256_rejected_with_zero_writes() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target_pip");
        seed_source_tree(&src);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let recipe = pip_recipe();
        let adapter = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);

        let plan = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &adapter,
        )
        .unwrap();

        let err = execute_move(&recipe, &plan, "0000deadbeef", &journal, &adapter).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!Path::new(&plan.staging_dir).exists());
        assert!(!target.exists());
        assert!(journal.list().unwrap().is_empty());
        assert_eq!(adapter.apply_count(), 0);
    }

    #[test]
    fn preflight_rejects_unsafe_plans() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        seed_source_tree(&src);
        let recipe = pip_recipe();

        // 1. Protected path (C:\Windows\Temp)
        let adapter_ok = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        let protected_err = build_plan(
            &recipe,
            Some(r"C:\Windows\Temp"),
            dir.path().join("t1").to_str().unwrap(),
            &adapter_ok,
        )
        .unwrap_err();
        assert_eq!(protected_err.kind(), io::ErrorKind::PermissionDenied);

        let protected_target_err = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            r"C:\Windows\Temp\pip-cache",
            &adapter_ok,
        )
        .unwrap_err();
        assert_eq!(protected_target_err.kind(), io::ErrorKind::PermissionDenied);

        // 2. Copy into self (target inside source)
        let self_err = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            src.join("nested_target").to_str().unwrap(),
            &adapter_ok,
        )
        .unwrap_err();
        assert_eq!(self_err.kind(), io::ErrorKind::InvalidInput);

        // 3. Insufficient free space
        let adapter_full = FixtureAdapter::new(None, 1024);
        let space_err = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            dir.path().join("t_space").to_str().unwrap(),
            &adapter_full,
        )
        .unwrap_err();
        assert_eq!(space_err.kind(), io::ErrorKind::StorageFull);

        // 4. Removable drive when disallowed
        let mut adapter_rem = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        adapter_rem.drive_info.is_removable = true;
        let rem_err = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            dir.path().join("t_rem").to_str().unwrap(),
            &adapter_rem,
        )
        .unwrap_err();
        assert_eq!(rem_err.kind(), io::ErrorKind::PermissionDenied);

        // 5. Running process
        let mut adapter_busy = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        adapter_busy.running = vec!["pip.exe".to_string()];
        let busy_err = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            dir.path().join("t_busy").to_str().unwrap(),
            &adapter_busy,
        )
        .unwrap_err();
        assert_eq!(busy_err.kind(), io::ErrorKind::ResourceBusy);
    }

    #[test]
    fn preflight_rejects_ntfs_junction_inside_source() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_with_junction");
        let junction_target = dir.path().join("outside_target");
        seed_source_tree(&src);
        fs::create_dir_all(&junction_target).unwrap();
        fs::write(junction_target.join("external.txt"), b"external").unwrap();

        let junction_link = src.join("linked_dir");
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&junction_link)
            .arg(&junction_target)
            .output();

        let created =
            matches!(status, Ok(ref out) if out.status.success()) && junction_link.exists();
        if !created {
            eprintln!("skipping NTFS junction preflight test: mklink /J unavailable");
            return;
        }

        let recipe = pip_recipe();
        let adapter = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        let err = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            dir.path().join("t_junc").to_str().unwrap(),
            &adapter,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn fault_during_copy_marks_failed_and_leaves_original_untouched() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target_pip");
        seed_source_tree(&src);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let recipe = pip_recipe();
        let adapter = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        let plan = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &adapter,
        )
        .unwrap();

        let err = execute_move_with_fault(
            &recipe,
            &plan,
            &plan.plan_sha256,
            &journal,
            &adapter,
            InjectFault::DuringCopy,
        )
        .unwrap_err();
        assert!(err.to_string().contains("injected fault"));

        let rec = journal.load(&plan.tx_id).unwrap();
        assert_eq!(rec.stage, TxStage::Failed);
        assert_eq!(adapter.apply_count(), 0);
        assert!(!target.exists());
        assert_eq!(
            fs::read(src.join("wheels").join("pkg-1.whl")).unwrap(),
            b"wheel-payload-alpha"
        );
    }

    #[test]
    fn fault_corrupt_staging_fails_verify_and_never_switches_over() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target_pip");
        seed_source_tree(&src);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let recipe = pip_recipe();
        let adapter = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        let plan = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &adapter,
        )
        .unwrap();

        let err = execute_move_with_fault(
            &recipe,
            &plan,
            &plan.plan_sha256,
            &journal,
            &adapter,
            InjectFault::CorruptStagingBeforeVerify,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let rec = journal.load(&plan.tx_id).unwrap();
        assert_eq!(rec.stage, TxStage::Failed);
        assert!(rec
            .history
            .iter()
            .all(|e| e.stage != TxStage::SwitchingOver));
        assert_eq!(adapter.apply_count(), 0);
        assert!(!target.exists());
    }

    #[test]
    fn fault_during_switch_over_rolls_back_and_restores_prior_value() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target_pip");
        seed_source_tree(&src);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let recipe = pip_recipe();
        let adapter = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        adapter.set_switch("PIP_CACHE_DIR", r"C:\prior\pip");

        let plan = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &adapter,
        )
        .unwrap();

        let err = execute_move_with_fault(
            &recipe,
            &plan,
            &plan.plan_sha256,
            &journal,
            &adapter,
            InjectFault::DuringSwitchOver,
        )
        .unwrap_err();
        assert!(err.to_string().contains("switch-over"));

        let rec = journal.load(&plan.tx_id).unwrap();
        assert_eq!(rec.stage, TxStage::RolledBack);
        assert_eq!(
            adapter.get_switch("PIP_CACHE_DIR").as_deref(),
            Some(r"C:\prior\pip")
        );
        assert!(src.join("wheels").join("pkg-1.whl").exists());
    }

    #[test]
    fn fault_in_test_stage_rolls_back_and_restores_prior_value() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target_pip");
        seed_source_tree(&src);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let recipe = pip_recipe();
        let adapter = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        adapter.set_switch("PIP_CACHE_DIR", r"C:\prior\pip");

        let plan = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &adapter,
        )
        .unwrap();

        let err = execute_move_with_fault(
            &recipe,
            &plan,
            &plan.plan_sha256,
            &journal,
            &adapter,
            InjectFault::FailTestStage,
        )
        .unwrap_err();
        assert!(err.to_string().contains("test stage"));

        let rec = journal.load(&plan.tx_id).unwrap();
        assert_eq!(rec.stage, TxStage::RolledBack);
        assert_eq!(
            adapter.get_switch("PIP_CACHE_DIR").as_deref(),
            Some(r"C:\prior\pip")
        );
        assert!(src.join("wheels").join("pkg-1.whl").exists());
    }

    #[test]
    fn explicit_undo_move_restores_prior_value_and_preserves_both_dirs() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target_pip");
        seed_source_tree(&src);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let recipe = pip_recipe();
        let adapter = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        adapter.set_switch("PIP_CACHE_DIR", r"C:\original\pip");

        let plan = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &adapter,
        )
        .unwrap();
        let completed =
            execute_move(&recipe, &plan, &plan.plan_sha256, &journal, &adapter).unwrap();
        assert_eq!(completed.stage, TxStage::AwaitingCleanupDecision);
        assert_eq!(
            adapter.get_switch("PIP_CACHE_DIR").as_deref(),
            Some(plan.target_dir.as_str())
        );

        let undone = undo_move(&completed.tx_id, &journal, &adapter).unwrap();
        assert_eq!(undone.stage, TxStage::RolledBack);
        assert_eq!(
            adapter.get_switch("PIP_CACHE_DIR").as_deref(),
            Some(r"C:\original\pip")
        );
        assert!(src.join("wheels").join("pkg-1.whl").exists());
        assert!(target.join("wheels").join("pkg-1.whl").exists());
    }

    #[test]
    fn preview_system_adapter_refuses_live_os_mutation() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target_pip");
        seed_source_tree(&src);
        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let recipe = pip_recipe();
        let fixture = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        let plan = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &fixture,
        )
        .unwrap();

        let adapter = PreviewSystemAdapter;
        assert!(!adapter.supports_live_switch_over());
        let err = adapter
            .apply_switch_target(
                SwitchOverOp::EnvVar {
                    name: EnvVarName::PipCacheDir,
                },
                Some(r"D:\pip-cache"),
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        let exec_err =
            execute_move(&recipe, &plan, &plan.plan_sha256, &journal, &adapter).unwrap_err();
        assert_eq!(exec_err.kind(), io::ErrorKind::Unsupported);
        assert!(!Path::new(&plan.staging_dir).exists());
        assert!(!target.exists());
        assert!(journal.list().unwrap().is_empty());
    }

    #[test]
    fn plan_sha256_is_stable_across_different_seconds() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target_pip");
        seed_source_tree(&src);

        let recipe = pip_recipe();
        let adapter = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        adapter.set_switch("PIP_CACHE_DIR", r"C:\prior\pip");

        let plan1 = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &adapter,
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let plan2 = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &adapter,
        )
        .unwrap();

        assert_ne!(plan1.tx_id, plan2.tx_id);
        assert_ne!(plan1.staging_dir, plan2.staging_dir);
        assert_eq!(plan1.plan_sha256, plan2.plan_sha256);
    }

    #[test]
    fn failed_rollback_records_failed_instead_of_rolled_back() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src_pip");
        let target = dir.path().join("target_pip");
        seed_source_tree(&src);

        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let recipe = pip_recipe();
        let mut adapter = FixtureAdapter::new(None, 10 * 1024 * 1024 * 1024);
        adapter.set_switch("PIP_CACHE_DIR", r"C:\prior\pip");
        adapter.fail_when_target_eq = Some(r"C:\prior\pip".to_string());

        let plan = build_plan(
            &recipe,
            Some(src.to_str().unwrap()),
            target.to_str().unwrap(),
            &adapter,
        )
        .unwrap();

        let err = execute_move_with_fault(
            &recipe,
            &plan,
            &plan.plan_sha256,
            &journal,
            &adapter,
            InjectFault::FailTestStage,
        )
        .unwrap_err();
        assert!(err.to_string().contains("test stage"));

        let rec = journal.load(&plan.tx_id).unwrap();
        assert_eq!(rec.stage, TxStage::Failed);
        assert!(rec
            .history
            .last()
            .is_some_and(|e| e.stage == TxStage::Failed && e.detail.contains("rollback failed")));
    }
}
