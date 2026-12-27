#![forbid(unsafe_code)]

//! Crash-safe, atomic JSON transaction journal for staged Offload moves.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Lifecycle stage of a staged move transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxStage {
    Detected,
    PreflightPassed,
    Copying,
    CopiedToStaging,
    Verified,
    SwitchingOver,
    SwitchedOver,
    Tested,
    AwaitingCleanupDecision,
    CleanedUp,
    RolledBack,
    Failed,
}

impl TxStage {
    /// Returns `true` if the transaction has not yet reached a terminal or decision state.
    pub fn is_incomplete(self) -> bool {
        !matches!(
            self,
            Self::AwaitingCleanupDecision | Self::CleanedUp | Self::RolledBack | Self::Failed
        )
    }

    /// Returns `true` if the transaction can still be rolled back to its prior state.
    pub fn is_reversible(self) -> bool {
        matches!(
            self,
            Self::Copying
                | Self::CopiedToStaging
                | Self::Verified
                | Self::SwitchingOver
                | Self::SwitchedOver
                | Self::Tested
                | Self::AwaitingCleanupDecision
        )
    }
}

/// Single timestamped transition in a transaction's history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageEvent {
    pub stage: TxStage,
    pub unix_seconds: u64,
    pub detail: String,
}

/// Persistent state for a single move transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxRecord {
    pub tx_id: String,
    pub recipe_id: String,
    pub plan_sha256: String,
    pub source_dir: String,
    pub staging_dir: String,
    pub target_dir: String,
    pub switch_over_key: String,
    pub prior_switch_value: Option<String>,
    pub stage: TxStage,
    pub file_count: u64,
    pub total_bytes: u64,
    pub history: Vec<StageEvent>,
}

/// Directory-backed atomic JSON journal for [`TxRecord`] entries.
pub struct Journal {
    dir: PathBuf,
}

impl Journal {
    /// Opens a journal rooted at `dir`, creating the directory if it does not exist.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    /// Opens a read-only handle to `dir` without creating the directory.
    pub fn open_readonly(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Returns the journal directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Atomically persists `record` via `<tx_id>.json.tmp` -> `sync_all()` -> `rename`.
    pub fn save(&self, record: &TxRecord) -> io::Result<()> {
        validate_tx_id(&record.tx_id)?;
        let final_path = self.record_path(&record.tx_id);
        let tmp_path = self.tmp_path(&record.tx_id);

        let payload = serde_json::to_vec_pretty(record).map_err(io::Error::from)?;
        {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&payload)?;
            file.sync_all()?;
        }
        // Close handle before renaming so Windows allows replacing an existing target.
        fs::rename(&tmp_path, &final_path)?;
        Ok(())
    }

    /// Advances `record` to `stage`, appends a [`StageEvent`], and saves atomically.
    ///
    /// `record` is only mutated if persisting succeeds.
    pub fn record_stage(
        &self,
        record: &mut TxRecord,
        stage: TxStage,
        detail: impl Into<String>,
    ) -> io::Result<()> {
        validate_tx_id(&record.tx_id)?;
        let mut candidate = record.clone();
        candidate.stage = stage;
        candidate.history.push(StageEvent {
            stage,
            unix_seconds: Self::now_unix_seconds(),
            detail: detail.into(),
        });
        self.save(&candidate)?;
        *record = candidate;
        Ok(())
    }

    /// Loads the transaction record for `tx_id`.
    pub fn load(&self, tx_id: &str) -> io::Result<TxRecord> {
        validate_tx_id(tx_id)?;
        let bytes = fs::read(self.record_path(tx_id))?;
        serde_json::from_slice(&bytes).map_err(io::Error::from)
    }

    /// Lists all `*.json` transaction records (ignoring `*.tmp`), sorted by `tx_id`.
    pub fn list(&self) -> io::Result<Vec<TxRecord>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut records = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if !entry.file_type()?.is_file() {
                continue;
            }
            let bytes = fs::read(&path)?;
            let record: TxRecord = serde_json::from_slice(&bytes).map_err(io::Error::from)?;
            records.push(record);
        }
        records.sort_by(|a, b| a.tx_id.cmp(&b.tx_id));
        Ok(records)
    }

    /// Lists all incomplete transaction records, sorted by `tx_id`.
    pub fn list_incomplete(&self) -> io::Result<Vec<TxRecord>> {
        let mut records = self.list()?;
        records.retain(|r| r.stage.is_incomplete());
        Ok(records)
    }

    /// Returns the current UNIX timestamp in whole seconds.
    pub fn now_unix_seconds() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn record_path(&self, tx_id: &str) -> PathBuf {
        self.dir.join(format!("{tx_id}.json"))
    }

    fn tmp_path(&self, tx_id: &str) -> PathBuf {
        self.dir.join(format!("{tx_id}.json.tmp"))
    }
}

fn validate_tx_id(tx_id: &str) -> io::Result<()> {
    let valid = !tx_id.is_empty()
        && tx_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tx_id must be non-empty and contain only [A-Za-z0-9_-]",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_record(tx_id: &str, stage: TxStage) -> TxRecord {
        TxRecord {
            tx_id: tx_id.to_string(),
            recipe_id: "test_recipe".to_string(),
            plan_sha256: "abc123".to_string(),
            source_dir: "C:\\src\\app".to_string(),
            staging_dir: "D:\\stage\\app".to_string(),
            target_dir: "D:\\target\\app".to_string(),
            switch_over_key: "APP_HOME".to_string(),
            prior_switch_value: Some("C:\\src\\app".to_string()),
            stage,
            file_count: 42,
            total_bytes: 1024,
            history: vec![],
        }
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempdir().unwrap();
        let journal = Journal::open(dir.path().join("journal")).unwrap();
        let rec = sample_record("tx-001_a", TxStage::Detected);

        journal.save(&rec).unwrap();
        assert!(journal.dir().join("tx-001_a.json").exists());
        assert!(!journal.dir().join("tx-001_a.json.tmp").exists());

        let loaded = journal.load("tx-001_a").unwrap();
        assert_eq!(loaded, rec);
    }

    #[test]
    fn record_stage_persists_history() {
        let dir = tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();
        let mut rec = sample_record("tx-hist", TxStage::Detected);

        journal
            .record_stage(&mut rec, TxStage::PreflightPassed, "free space ok")
            .unwrap();
        journal
            .record_stage(&mut rec, TxStage::Copying, "started copy")
            .unwrap();

        let loaded = journal.load("tx-hist").unwrap();
        assert_eq!(loaded.stage, TxStage::Copying);
        assert_eq!(loaded.history.len(), 2);
        assert_eq!(loaded.history[0].stage, TxStage::PreflightPassed);
        assert_eq!(loaded.history[0].detail, "free space ok");
        assert_eq!(loaded.history[1].stage, TxStage::Copying);
        assert_eq!(loaded.history[1].detail, "started copy");
    }

    #[test]
    fn stage_predicates_match_contract() {
        let incomplete = [
            TxStage::Detected,
            TxStage::PreflightPassed,
            TxStage::Copying,
            TxStage::CopiedToStaging,
            TxStage::Verified,
            TxStage::SwitchingOver,
            TxStage::SwitchedOver,
            TxStage::Tested,
        ];
        for s in incomplete {
            assert!(s.is_incomplete(), "{s:?} should be incomplete");
        }
        for s in [
            TxStage::AwaitingCleanupDecision,
            TxStage::CleanedUp,
            TxStage::RolledBack,
            TxStage::Failed,
        ] {
            assert!(!s.is_incomplete(), "{s:?} should not be incomplete");
        }

        let reversible = [
            TxStage::Copying,
            TxStage::CopiedToStaging,
            TxStage::Verified,
            TxStage::SwitchingOver,
            TxStage::SwitchedOver,
            TxStage::Tested,
            TxStage::AwaitingCleanupDecision,
        ];
        for s in reversible {
            assert!(s.is_reversible(), "{s:?} should be reversible");
        }
        for s in [
            TxStage::Detected,
            TxStage::PreflightPassed,
            TxStage::CleanedUp,
            TxStage::RolledBack,
            TxStage::Failed,
        ] {
            assert!(!s.is_reversible(), "{s:?} should not be reversible");
        }
    }

    #[test]
    fn rejects_invalid_and_traversal_tx_ids() {
        let dir = tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();

        for bad in ["../evil", "a/b", "a\\b", "", "tx.1", "tx 1"] {
            let rec = sample_record(bad, TxStage::Detected);
            let save_err = journal.save(&rec).unwrap_err();
            assert_eq!(save_err.kind(), io::ErrorKind::InvalidInput);

            let load_err = journal.load(bad).unwrap_err();
            assert_eq!(load_err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn list_ignores_tmp_and_filters_incomplete() {
        let dir = tempdir().unwrap();
        let journal = Journal::open(dir.path()).unwrap();

        journal
            .save(&sample_record("tx-03", TxStage::AwaitingCleanupDecision))
            .unwrap();
        journal
            .save(&sample_record("tx-01", TxStage::Copying))
            .unwrap();
        journal
            .save(&sample_record("tx-04", TxStage::RolledBack))
            .unwrap();
        journal
            .save(&sample_record("tx-02", TxStage::Verified))
            .unwrap();
        journal
            .save(&sample_record("tx-05", TxStage::Failed))
            .unwrap();

        // Leftover crash temp files must be ignored by list().
        fs::write(dir.path().join("tx-crash.json.tmp"), b"{not valid json").unwrap();
        fs::write(dir.path().join("other.tmp"), b"junk").unwrap();

        let all = journal.list().unwrap();
        let all_ids: Vec<&str> = all.iter().map(|r| r.tx_id.as_str()).collect();
        assert_eq!(all_ids, vec!["tx-01", "tx-02", "tx-03", "tx-04", "tx-05"]);

        let incomplete = journal.list_incomplete().unwrap();
        let inc_ids: Vec<&str> = incomplete.iter().map(|r| r.tx_id.as_str()).collect();
        assert_eq!(inc_ids, vec!["tx-01", "tx-02"]);
    }

    #[test]
    fn open_readonly_and_record_stage_failure_leave_state_unchanged() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let ro = Journal::open_readonly(&missing);

        assert!(!missing.exists());
        assert!(ro.list().unwrap().is_empty());

        let mut rec = sample_record("tx-fail", TxStage::Detected);
        let err = ro
            .record_stage(&mut rec, TxStage::PreflightPassed, "should fail")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(rec.stage, TxStage::Detected);
        assert!(rec.history.is_empty());
    }
}
