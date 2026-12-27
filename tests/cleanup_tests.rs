use std::fs;
use std::path::Path;
use std::process::Command;

use offload::journal::{Journal, TxRecord, TxStage};
use tempfile::tempdir;

fn seed_fixture_tree(dir: &Path) -> (u64, u64) {
    fs::create_dir_all(dir.join("nested")).unwrap();
    let a = b"offload-cleanup-fixture-alpha";
    let b = b"offload-cleanup-fixture-beta-12345";
    fs::write(dir.join("alpha.bin"), a).unwrap();
    fs::write(dir.join("nested").join("beta.bin"), b).unwrap();
    (2, (a.len() + b.len()) as u64)
}

#[test]
fn cli_cleanup_rejects_protected_and_unknown_paths() {
    let exe = env!("CARGO_BIN_EXE_offload");
    let dir = tempdir().unwrap();
    let unknown_dir = dir.path().join("unrecognized_user_data");
    seed_fixture_tree(&unknown_dir);

    for blocked in [
        r"C:\Windows\Temp",
        r"C:\Program Files",
        r"\\?\unc\127.0.0.1\c$\windows",
        r"\\.\C:\temp",
        r"C:\Users\alice\",
    ] {
        let out = Command::new(exe)
            .args(["cleanup", blocked])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected cleanup to reject protected path {blocked}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.trim().is_empty(),
            "expected diagnostic error on stderr for {blocked}"
        );
    }

    let out_unknown = Command::new(exe)
        .args(["cleanup", unknown_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out_unknown.status.success(),
        "expected cleanup to reject unknown path"
    );
    let stderr = String::from_utf8_lossy(&out_unknown.stderr);
    assert!(
        stderr.contains("unknown"),
        "expected 'unknown' rejection message, got: {stderr}"
    );
    assert!(unknown_dir.join("alpha.bin").exists());
    assert!(unknown_dir.join("nested").join("beta.bin").exists());
}

#[test]
fn cli_cleanup_tx_preview_and_live_gate() {
    let exe = env!("CARGO_BIN_EXE_offload");
    let dir = tempdir().unwrap();
    let source_dir = dir.path().join("source_pip");
    let target_dir = dir.path().join("target_pip");
    let state_dir = dir.path().join("journal");

    let (file_count, total_bytes) = seed_fixture_tree(&source_dir);
    seed_fixture_tree(&target_dir);

    let journal = Journal::open(&state_dir).unwrap();
    let tx_id = "tx-m5-preview-01";
    let record = TxRecord {
        tx_id: tx_id.to_string(),
        recipe_id: "pip-cache".to_string(),
        plan_sha256: "0".repeat(64),
        source_dir: source_dir.to_string_lossy().into_owned(),
        staging_dir: dir.path().join("staging").to_string_lossy().into_owned(),
        target_dir: target_dir.to_string_lossy().into_owned(),
        switch_over_key: "PIP_CACHE_DIR".to_string(),
        prior_switch_value: None,
        stage: TxStage::AwaitingCleanupDecision,
        file_count,
        total_bytes,
        history: vec![],
    };
    journal.save(&record).unwrap();

    let out_json = Command::new(exe)
        .args([
            "cleanup-tx",
            tx_id,
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_json.status.success(),
        "cleanup-tx preview failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );

    let preview: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["tx_id"], tx_id);
    let sha = preview["plan_sha256"].as_str().unwrap();
    assert_eq!(sha.len(), 64);
    assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(source_dir.join("alpha.bin").exists());
    assert!(source_dir.join("nested").join("beta.bin").exists());

    let out_txt = Command::new(exe)
        .args([
            "cleanup-tx",
            tx_id,
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_txt.status.success());
    let txt = String::from_utf8_lossy(&out_txt.stdout);
    assert!(txt.contains("READ-ONLY DRY RUN"));
    assert!(txt.contains(sha));

    let out_exec = Command::new(exe)
        .args([
            "cleanup-tx",
            tx_id,
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--execute",
            "--confirm",
            sha,
        ])
        .output()
        .unwrap();
    assert!(
        !out_exec.status.success(),
        "live cleanup must fail closed while gated"
    );
    let stderr = String::from_utf8_lossy(&out_exec.stderr);
    assert!(
        stderr.contains("Live deletion is disabled"),
        "expected live-gate error, got: {stderr}"
    );
    assert!(source_dir.join("alpha.bin").exists());
    assert!(source_dir.join("nested").join("beta.bin").exists());
}

#[test]
fn cli_cleanup_tx_rejects_incomplete_tx() {
    let exe = env!("CARGO_BIN_EXE_offload");
    let dir = tempdir().unwrap();
    let source_dir = dir.path().join("source_incomplete");
    let target_dir = dir.path().join("target_incomplete");
    let state_dir = dir.path().join("journal");

    let (file_count, total_bytes) = seed_fixture_tree(&source_dir);
    fs::create_dir_all(&target_dir).unwrap();

    let journal = Journal::open(&state_dir).unwrap();
    let tx_id = "tx-m5-copying-01";
    let record = TxRecord {
        tx_id: tx_id.to_string(),
        recipe_id: "pip-cache".to_string(),
        plan_sha256: "1".repeat(64),
        source_dir: source_dir.to_string_lossy().into_owned(),
        staging_dir: dir.path().join("staging").to_string_lossy().into_owned(),
        target_dir: target_dir.to_string_lossy().into_owned(),
        switch_over_key: "PIP_CACHE_DIR".to_string(),
        prior_switch_value: None,
        stage: TxStage::Copying,
        file_count,
        total_bytes,
        history: vec![],
    };
    journal.save(&record).unwrap();

    let out = Command::new(exe)
        .args([
            "cleanup-tx",
            tx_id,
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected cleanup-tx to reject incomplete Copying transaction"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Copying") && stderr.contains("AwaitingCleanupDecision"),
        "expected stage rejection message, got: {stderr}"
    );
    assert!(source_dir.join("alpha.bin").exists());
    assert!(source_dir.join("nested").join("beta.bin").exists());
}
