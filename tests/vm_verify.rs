//! Disposable Windows VM verification suite for Milestone 4 live switch-over
//! and Milestone 5 live cleanup.
//!
//! Safety guards:
//! - Compiled ONLY on Windows with `--features live-os`.
//! - Every test is `#[ignore]`.
//! - Every test refuses to run unless BOTH `GITHUB_ACTIONS=true` AND
//!   `OFFLOAD_DISPOSABLE_VM=1` are set, preventing accidental runs on a host PC.

#![cfg(all(windows, feature = "live-os"))]

use std::fs;
use std::path::Path;
use std::process::Command;

use offload::cleanup::{build_tx_cleanup_plan, execute_cleanup, CleanupPolicy};
use offload::journal::{Journal, TxStage};
use offload::migrator::{build_plan, execute_move, undo_move, LiveWindowsAdapter, PlatformAdapter};
use offload::recipe::{find_bundled_recipe, EnvVarName, KnownFolderName, SwitchOverOp};
use offload::rules::normalize_for_match;
use offload::scanner::{scan_path, ScanOptions};
use tempfile::tempdir;

fn require_disposable_vm() {
    assert_eq!(
        std::env::var("GITHUB_ACTIONS").as_deref(),
        Ok("true"),
        "Refusing to run live OS verification outside GitHub Actions ephemeral VM."
    );
    assert_eq!(
        std::env::var("OFFLOAD_DISPOSABLE_VM").as_deref(),
        Ok("1"),
        "Set OFFLOAD_DISPOSABLE_VM=1 only inside a disposable Windows VM."
    );
}

struct EnvRestoreGuard {
    op: SwitchOverOp,
    prior: Option<String>,
}

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        let adapter = LiveWindowsAdapter;
        let _ = adapter.apply_switch_target(self.op, self.prior.as_deref());
    }
}

struct DownloadsRestoreGuard {
    prior: String,
}

impl Drop for DownloadsRestoreGuard {
    fn drop(&mut self) {
        let adapter = LiveWindowsAdapter;
        let _ = adapter.apply_switch_target(
            SwitchOverOp::KnownFolder {
                folder: KnownFolderName::Downloads,
            },
            Some(&self.prior),
        );
    }
}

#[test]
#[ignore = "disposable Windows VM only"]
fn vm_real_hkcu_env_pip_cache_move_and_stage7_cleanup() {
    require_disposable_vm();

    let adapter = LiveWindowsAdapter;
    let op = SwitchOverOp::EnvVar {
        name: EnvVarName::PipCacheDir,
    };
    let prior = adapter.read_switch_target(op).unwrap();
    let _guard = EnvRestoreGuard {
        op,
        prior: prior.clone(),
    };

    let dir = tempdir().unwrap();
    let source = dir.path().join("pip_cache_src");
    let target = dir.path().join("pip_cache_dst");
    let state = dir.path().join("journal");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(source.join("wheel.bin"), vec![0xABu8; 4096]).unwrap();

    let recipe = find_bundled_recipe("pip-cache").unwrap();
    let journal = Journal::open(&state).unwrap();
    let plan = build_plan(
        &recipe,
        Some(source.to_str().unwrap()),
        target.to_str().unwrap(),
        &adapter,
    )
    .unwrap();

    let tx = execute_move(&recipe, &plan, &plan.plan_sha256, &journal, &adapter).unwrap();
    assert_eq!(tx.stage, TxStage::AwaitingCleanupDecision);
    assert!(
        source.exists(),
        "original must remain intact before Stage 7"
    );
    assert_eq!(
        fs::read(target.join("wheel.bin")).unwrap(),
        vec![0xABu8; 4096]
    );

    // Confirm real HKCU\Environment\PIP_CACHE_DIR switched.
    let live_val = adapter.read_switch_target(op).unwrap().unwrap();
    assert_eq!(
        normalize_for_match(&live_val),
        normalize_for_match(target.to_str().unwrap())
    );

    // Execute Stage 7 confirmed cleanup of the original copy on the disposable VM.
    let cplan = build_tx_cleanup_plan(&tx.tx_id, &journal).unwrap();
    let cres = execute_cleanup(
        &cplan,
        &cplan.plan_sha256,
        CleanupPolicy::FixtureAllowed,
        Some(&journal),
    )
    .unwrap();
    assert_eq!(cres.removed_files, 1);
    assert!(!source.exists());
    assert!(target.join("wheel.bin").exists());
    assert_eq!(journal.load(&tx.tx_id).unwrap().stage, TxStage::CleanedUp);
}

#[test]
#[ignore = "disposable Windows VM only"]
fn vm_real_hkcu_env_ollama_models_move_and_undo() {
    require_disposable_vm();

    let adapter = LiveWindowsAdapter;
    let op = SwitchOverOp::EnvVar {
        name: EnvVarName::OllamaModels,
    };
    let prior = adapter.read_switch_target(op).unwrap();
    let _guard = EnvRestoreGuard {
        op,
        prior: prior.clone(),
    };

    let dir = tempdir().unwrap();
    let source = dir.path().join("ollama_src");
    let target = dir.path().join("ollama_dst");
    let state = dir.path().join("journal");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(source.join("manifest.json"), b"{\"models\":[]}").unwrap();

    let recipe = find_bundled_recipe("ollama-models").unwrap();
    let journal = Journal::open(&state).unwrap();
    let plan = build_plan(
        &recipe,
        Some(source.to_str().unwrap()),
        target.to_str().unwrap(),
        &adapter,
    )
    .unwrap();

    let tx = execute_move(&recipe, &plan, &plan.plan_sha256, &journal, &adapter).unwrap();
    assert_eq!(tx.stage, TxStage::AwaitingCleanupDecision);

    let live_after_move = adapter.read_switch_target(op).unwrap().unwrap();
    assert_eq!(
        normalize_for_match(&live_after_move),
        normalize_for_match(target.to_str().unwrap())
    );

    let undone = undo_move(&tx.tx_id, &journal, &adapter).unwrap();
    assert_eq!(undone.stage, TxStage::RolledBack);
    assert_eq!(adapter.read_switch_target(op).unwrap(), prior);
    assert!(source.join("manifest.json").exists());
    assert!(target.join("manifest.json").exists());
}

#[test]
#[ignore = "disposable Windows VM only"]
fn vm_real_known_folder_downloads_redirect_and_restore() {
    require_disposable_vm();

    let adapter = LiveWindowsAdapter;
    let op = SwitchOverOp::KnownFolder {
        folder: KnownFolderName::Downloads,
    };
    let original = adapter.read_switch_target(op).unwrap().unwrap();
    let _guard = DownloadsRestoreGuard {
        prior: original.clone(),
    };

    let dir = tempdir().unwrap();
    let source = dir.path().join("dl_src");
    let target = dir.path().join("dl_dst");
    let state = dir.path().join("journal");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(source.join("sample.txt"), b"hello downloads").unwrap();

    let recipe = find_bundled_recipe("windows-known-folder-downloads").unwrap();
    let journal = Journal::open(&state).unwrap();
    let plan = build_plan(
        &recipe,
        Some(source.to_str().unwrap()),
        target.to_str().unwrap(),
        &adapter,
    )
    .unwrap();

    let tx = execute_move(&recipe, &plan, &plan.plan_sha256, &journal, &adapter).unwrap();
    assert_eq!(tx.stage, TxStage::AwaitingCleanupDecision);

    let live_after = adapter.read_switch_target(op).unwrap().unwrap();
    assert_eq!(
        normalize_for_match(&live_after),
        normalize_for_match(target.to_str().unwrap())
    );

    let undone = undo_move(&tx.tx_id, &journal, &adapter).unwrap();
    assert_eq!(undone.stage, TxStage::RolledBack);

    let restored = adapter.read_switch_target(op).unwrap().unwrap();
    assert_eq!(
        normalize_for_match(&restored),
        normalize_for_match(&original)
    );
}

#[test]
#[ignore = "disposable Windows VM only"]
fn vm_real_process_check_detects_self() {
    require_disposable_vm();

    let adapter = LiveWindowsAdapter;
    let current_exe = std::env::current_exe().unwrap();
    let exe_name = current_exe
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let found = adapter
        .running_processes(std::slice::from_ref(&exe_name))
        .unwrap();
    assert!(
        found.iter().any(|n| n.eq_ignore_ascii_case(&exe_name)),
        "expected {exe_name} in {found:?}"
    );

    let none = adapter
        .running_processes(&["offload_nonexistent_process_12345.exe".to_string()])
        .unwrap();
    assert!(none.is_empty());
}

#[test]
#[ignore = "disposable Windows VM only"]
fn vm_real_symlink_junction_and_hardlink_on_windows_vm() {
    require_disposable_vm();

    let dir = tempdir().unwrap();
    let external = dir.path().join("external");
    let scan_root = dir.path().join("root");
    fs::create_dir_all(&external).unwrap();
    fs::create_dir_all(&scan_root).unwrap();
    fs::write(external.join("secret.bin"), vec![1u8; 4096]).unwrap();
    fs::write(scan_root.join("local.bin"), vec![2u8; 100]).unwrap();

    // Real directory symlink (fails locally with WinError 1314; succeeds on CI VM or Dev Mode).
    let link = scan_root.join("ext_symlink");
    match std::os::windows::fs::symlink_dir(&external, &link) {
        Ok(()) => {
            let res = scan_path(scan_root.to_str().unwrap(), &ScanOptions::default()).unwrap();
            assert_eq!(res.symlink_count, 1);
            assert_eq!(res.file_count, 1);
            assert_eq!(res.unique_bytes, 100);
        }
        Err(e) => {
            println!("NOTE: symlink_dir unavailable on this runner: {e}");
        }
    }

    // Real NTFS junction created via mklink /J.
    let junc = scan_root.join("ext_junction");
    let out = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&junc)
        .arg(&external)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = scan_path(scan_root.to_str().unwrap(), &ScanOptions::default()).unwrap();
    assert_eq!(res.junction_count, 1);
    assert!(Path::new(&external).join("secret.bin").exists());
}
