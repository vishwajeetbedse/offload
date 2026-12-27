use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use offload::journal::{Journal, TxRecord, TxStage};
use offload::migrator::{build_plan, execute_move, undo_move, PlatformAdapter, TargetDriveInfo};
use offload::recipe::{find_bundled_recipe, Recipe, SwitchOverOp};
use tempfile::tempdir;

struct FixtureAdapter {
    default_source: Option<String>,
    drive_info: TargetDriveInfo,
    switch_targets: RefCell<HashMap<String, String>>,
}

impl FixtureAdapter {
    fn new(default_source: Option<String>, free_bytes: u64) -> Self {
        Self {
            default_source,
            drive_info: TargetDriveInfo {
                mount: "D:\\".to_string(),
                filesystem: Some("NTFS".to_string()),
                is_removable: false,
                free_bytes,
            },
            switch_targets: RefCell::new(HashMap::new()),
        }
    }

    fn key(op: SwitchOverOp) -> &'static str {
        match op {
            SwitchOverOp::EnvVar { name } => name.as_str(),
            SwitchOverOp::KnownFolder { folder } => folder.as_str(),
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
}

impl PlatformAdapter for FixtureAdapter {
    fn default_source_dir(&self, _recipe: &Recipe) -> Option<String> {
        self.default_source.clone()
    }

    fn running_processes(&self, _process_names: &[String]) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn target_drive_info(&self, _target_dir: &str) -> io::Result<TargetDriveInfo> {
        Ok(self.drive_info.clone())
    }

    fn read_switch_target(&self, op: SwitchOverOp) -> io::Result<Option<String>> {
        Ok(self.switch_targets.borrow().get(Self::key(op)).cloned())
    }

    fn apply_switch_target(&self, op: SwitchOverOp, new_target: Option<&str>) -> io::Result<()> {
        let key = Self::key(op).to_string();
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

fn seed_fixture_tree(src: &Path, tag: &str) {
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(
        src.join("payload.bin"),
        format!("fixture-payload-{tag}").as_bytes(),
    )
    .unwrap();
    fs::write(
        src.join("sub").join("manifest.json"),
        format!(r#"{{"recipe":"{tag}"}}"#).as_bytes(),
    )
    .unwrap();
}

#[test]
fn cli_recipes_json_and_table() {
    let exe = env!("CARGO_BIN_EXE_offload");

    let out_json = Command::new(exe)
        .args(["recipes", "--json"])
        .output()
        .unwrap();
    assert!(out_json.status.success());

    let parsed: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    let arr = parsed.as_array().unwrap();
    assert_eq!(arr.len(), 3);

    let ids: Vec<&str> = arr
        .iter()
        .map(|r| r["metadata"]["id"].as_str().unwrap())
        .collect();
    for expected in [
        "windows-known-folder-downloads",
        "pip-cache",
        "ollama-models",
    ] {
        assert!(ids.contains(&expected), "missing recipe {expected} in JSON");
    }

    let out_tbl = Command::new(exe).args(["recipes"]).output().unwrap();
    assert!(out_tbl.status.success());
    let tbl = String::from_utf8_lossy(&out_tbl.stdout);
    assert!(tbl.contains("Recipe ID") && tbl.contains("Risk Label"));
    for expected in [
        "windows-known-folder-downloads",
        "pip-cache",
        "ollama-models",
    ] {
        assert!(tbl.contains(expected), "missing recipe {expected} in table");
    }
}

#[test]
fn cli_move_dry_run_never_mutates_and_requires_confirm() {
    let exe = env!("CARGO_BIN_EXE_offload");
    let dir = tempdir().unwrap();
    let src = dir.path().join("src_pip");
    let target = dir.path().join("dst_pip");
    let state_dir = dir.path().join("state_should_not_exist");
    seed_fixture_tree(&src, "pip-cache");
    fs::create_dir_all(&target).unwrap();

    let out = Command::new(exe)
        .args([
            "move",
            "pip-cache",
            "--to",
            target.to_str().unwrap(),
            "--source",
            src.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["dry_run"], true);
    assert_eq!(plan["recipe_id"], "pip-cache");
    let sha = plan["plan_sha256"].as_str().unwrap();
    assert_eq!(sha.len(), 64);
    assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));

    // Dry-run must leave target empty and never create state_dir.
    assert!(fs::read_dir(&target).unwrap().next().is_none());
    assert!(!state_dir.exists());

    // Text preview should contain the exact READ-ONLY DRY RUN banner and confirm token.
    let out_txt = Command::new(exe)
        .args([
            "move",
            "pip-cache",
            "--to",
            target.to_str().unwrap(),
            "--source",
            src.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_txt.status.success());
    let txt = String::from_utf8_lossy(&out_txt.stdout);
    assert!(txt.contains("READ-ONLY DRY RUN"));
    assert!(txt.contains(sha));

    // --execute without --confirm must fail closed.
    let out_no_confirm = Command::new(exe)
        .args([
            "move",
            "pip-cache",
            "--to",
            target.to_str().unwrap(),
            "--source",
            src.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--execute",
        ])
        .output()
        .unwrap();
    assert!(!out_no_confirm.status.success());
    assert!(!state_dir.exists());
    assert!(fs::read_dir(&target).unwrap().next().is_none());

    // --execute with wrong --confirm must fail closed.
    let out_bad_confirm = Command::new(exe)
        .args([
            "move",
            "pip-cache",
            "--to",
            target.to_str().unwrap(),
            "--source",
            src.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--execute",
            "--confirm",
            "bad",
        ])
        .output()
        .unwrap();
    assert!(!out_bad_confirm.status.success());
    assert!(!state_dir.exists());
    assert!(fs::read_dir(&target).unwrap().next().is_none());

    // --execute with the actual previewed plan_sha256 must verify stability across invocations
    // and fail cleanly before creating staging_dir or copying into target_dir.
    let exec_state_dir = dir.path().join("state_exec");
    let out_exec = Command::new(exe)
        .args([
            "move",
            "pip-cache",
            "--to",
            target.to_str().unwrap(),
            "--source",
            src.to_str().unwrap(),
            "--state-dir",
            exec_state_dir.to_str().unwrap(),
            "--execute",
            "--confirm",
            sha,
        ])
        .output()
        .unwrap();
    assert!(!out_exec.status.success());
    let exec_err = String::from_utf8_lossy(&out_exec.stderr);
    assert!(
        exec_err.contains("does not support live switch-over"),
        "unexpected stderr: {exec_err}"
    );
    assert!(fs::read_dir(&target).unwrap().next().is_none());
    assert!(
        !fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with(".offload-staging-")),
        "staging_dir must not be created when live switch-over is disabled"
    );
}

#[test]
fn cli_journal_lists_records_and_flags_incomplete() {
    let exe = env!("CARGO_BIN_EXE_offload");
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("journal");
    let journal = Journal::open(&state_dir).unwrap();

    let rec = TxRecord {
        tx_id: "tx-incomplete-001".to_string(),
        recipe_id: "pip-cache".to_string(),
        plan_sha256: "a".repeat(64),
        source_dir: dir.path().join("src").to_string_lossy().into_owned(),
        staging_dir: dir.path().join("stage").to_string_lossy().into_owned(),
        target_dir: dir.path().join("target").to_string_lossy().into_owned(),
        switch_over_key: "PIP_CACHE_DIR".to_string(),
        prior_switch_value: None,
        stage: TxStage::Copying,
        file_count: 2,
        total_bytes: 128,
        history: Vec::new(),
    };
    journal.save(&rec).unwrap();

    let out_txt = Command::new(exe)
        .args(["journal", "--state-dir", state_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_txt.status.success());
    let txt = String::from_utf8_lossy(&out_txt.stdout);
    assert!(txt.contains("tx-incomplete-001"));
    assert!(txt.contains("[INCOMPLETE]"));

    let out_json = Command::new(exe)
        .args([
            "journal",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_json.status.success());
    let entries: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    let arr = entries.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["tx_id"], "tx-incomplete-001");
    assert_eq!(arr[0]["stage"], "copying");
    assert_eq!(arr[0]["incomplete"], true);
}

#[test]
fn all_three_bundled_recipes_complete_7_stage_fixture_move_and_undo() {
    let dir = tempdir().unwrap();
    let journal = Journal::open(dir.path().join("journal")).unwrap();

    let cases = [
        (
            "windows-known-folder-downloads",
            "FOLDERID_Downloads",
            Some(r"C:\Users\fixture\Downloads"),
        ),
        ("pip-cache", "PIP_CACHE_DIR", Some(r"C:\old\pip-cache")),
        ("ollama-models", "OLLAMA_MODELS", None),
    ];

    for (recipe_id, switch_key, prior_val) in cases {
        let recipe = find_bundled_recipe(recipe_id).expect("bundled recipe exists");
        let case_dir = dir.path().join(recipe_id);
        let src = case_dir.join("source");
        let target = case_dir.join("target");
        seed_fixture_tree(&src, recipe_id);

        let adapter = FixtureAdapter::new(
            Some(src.to_string_lossy().into_owned()),
            10 * 1024 * 1024 * 1024,
        );
        if let Some(prev) = prior_val {
            adapter.set_switch(switch_key, prev);
        }

        let plan = build_plan(&recipe, None, target.to_str().unwrap(), &adapter).unwrap();
        assert_eq!(plan.recipe_id, recipe_id);
        assert_eq!(plan.switch_over_key, switch_key);

        let rec = execute_move(&recipe, &plan, &plan.plan_sha256, &journal, &adapter).unwrap();
        assert_eq!(rec.stage, TxStage::AwaitingCleanupDecision);
        assert_eq!(
            adapter.get_switch(switch_key).as_deref(),
            Some(plan.target_dir.as_str())
        );

        // Both original and target directories must contain the verified files.
        assert!(src.join("payload.bin").exists());
        assert!(src.join("sub").join("manifest.json").exists());
        assert_eq!(
            fs::read(target.join("payload.bin")).unwrap(),
            fs::read(src.join("payload.bin")).unwrap()
        );
        assert_eq!(
            fs::read(target.join("sub").join("manifest.json")).unwrap(),
            fs::read(src.join("sub").join("manifest.json")).unwrap()
        );

        // Undo must restore prior switch target and preserve both original and target files.
        let undone = undo_move(&rec.tx_id, &journal, &adapter).unwrap();
        assert_eq!(undone.stage, TxStage::RolledBack);
        assert_eq!(adapter.get_switch(switch_key).as_deref(), prior_val);
        assert!(src.join("payload.bin").exists());
        assert!(target.join("payload.bin").exists());
    }
}
