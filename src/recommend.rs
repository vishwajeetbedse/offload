#![forbid(unsafe_code)]

use std::cmp::Reverse;

use serde::Serialize;

use crate::drives::DriveInfo;
use crate::rules::{lookup_rule, normalize_for_match, ActionKind, Classification, Classifier};
use crate::scanner::FolderSummary;

#[derive(Debug, Clone, Serialize)]
pub struct Recommendation {
    pub path: String,
    pub unique_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub risk_label: &'static str,
    pub rule_id: &'static str,
    pub action_kind: ActionKind,
    pub reason: &'static str,
    pub method: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecommendationReport {
    pub scan_root: String,
    pub dry_run: bool,
    pub suggested_target_drive: Option<String>,
    pub suggested_target_free_bytes: Option<u64>,
    pub usually_safe_bytes: u64,
    pub safe_with_catch_bytes: u64,
    pub official_method_bytes: u64,
    pub protected_bytes: u64,
    pub recommendations: Vec<Recommendation>,
}

fn drive_letter(path: &str) -> Option<u8> {
    let norm = normalize_for_match(path);
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(bytes[0].to_ascii_lowercase())
    } else {
        None
    }
}

fn is_same_or_descendant(child: &str, parent: &str) -> bool {
    if child == parent {
        return true;
    }
    if parent.ends_with('\\') {
        child.starts_with(parent)
    } else {
        child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('\\'))
    }
}

fn is_strict_descendant(child: &str, parent: &str) -> bool {
    child != parent && is_same_or_descendant(child, parent)
}

/// Select the fixed NTFS drive with the largest free space on a different drive letter
/// from `scan_root`.
pub fn pick_target_drive(scan_root: &str, drives: &[DriveInfo]) -> Option<(String, u64)> {
    let source_letter = drive_letter(scan_root);
    drives
        .iter()
        .filter(|d| d.error.is_none())
        .filter(|d| d.drive_type.eq_ignore_ascii_case("fixed"))
        .filter(|d| {
            d.filesystem
                .as_deref()
                .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"))
        })
        .filter(|d| drive_letter(&d.mount).is_some_and(|dl| Some(dl) != source_letter))
        .filter_map(|d| d.free_bytes.map(|free| (d, free)))
        .max_by(|(da, fa), (db, fb)| fa.cmp(fb).then_with(|| db.mount.cmp(&da.mount)))
        .map(|(d, free)| (d.mount.clone(), free))
}

struct MatchedItem<'a> {
    norm_path: String,
    folder: &'a FolderSummary,
    label: &'static str,
    rule_id: &'static str,
    action_kind: ActionKind,
    reason: &'static str,
    method: Option<&'static str>,
}

impl MatchedItem<'_> {
    fn into_recommendation(self) -> Recommendation {
        Recommendation {
            path: self.folder.path.clone(),
            unique_bytes: self.folder.unique_bytes,
            logical_bytes: self.folder.logical_bytes,
            file_count: self.folder.file_count,
            risk_label: self.label,
            rule_id: self.rule_id,
            action_kind: self.action_kind,
            reason: self.reason,
            method: self.method,
        }
    }
}

fn dedup_bucket<'a>(mut items: Vec<MatchedItem<'a>>) -> Vec<MatchedItem<'a>> {
    items.sort_by(|a, b| {
        a.norm_path
            .len()
            .cmp(&b.norm_path.len())
            .then_with(|| a.norm_path.cmp(&b.norm_path))
            .then_with(|| Reverse(a.folder.unique_bytes).cmp(&Reverse(b.folder.unique_bytes)))
            .then_with(|| a.folder.path.cmp(&b.folder.path))
    });

    let mut kept: Vec<MatchedItem<'a>> = Vec::with_capacity(items.len());
    for item in items {
        if kept
            .iter()
            .any(|parent| is_same_or_descendant(&item.norm_path, &parent.norm_path))
        {
            continue;
        }
        kept.push(item);
    }
    kept
}

/// Build a dry-run recommendation report from matched folders, deduplicating overlapping
/// ancestors per action bucket and computing non-overlapping byte totals across all matches.
pub fn build_recommendations(
    scan_root: &str,
    matched_folders: &[FolderSummary],
    drives: &[DriveInfo],
    top: usize,
    show_all: bool,
) -> RecommendationReport {
    let suggested = pick_target_drive(scan_root, drives);
    let suggested_target_drive = suggested.as_ref().map(|(mount, _)| mount.clone());
    let suggested_target_free_bytes = suggested.map(|(_, free)| free);
    let classifier = Classifier::from_env();

    let mut reclaimable = Vec::new();
    let mut official = Vec::new();
    let mut protected = Vec::new();

    for folder in matched_folders {
        let cls = folder
            .rule_id
            .and_then(lookup_rule)
            .map(|spec| Classification {
                label: spec.label,
                rule_id: Some(spec.rule_id),
                reason: spec.reason,
                action_kind: spec.action_kind,
                method: spec.method,
            })
            .unwrap_or_else(|| classifier.classify(&folder.path));
        let Some(rule_id) = cls.rule_id else {
            continue;
        };
        let item = MatchedItem {
            norm_path: normalize_for_match(&folder.path),
            folder,
            label: cls.label,
            rule_id,
            action_kind: cls.action_kind,
            reason: cls.reason,
            method: cls.method,
        };
        match cls.action_kind {
            ActionKind::Unknown => continue,
            ActionKind::Cleanable | ActionKind::Movable => reclaimable.push(item),
            ActionKind::OfficialMethod => official.push(item),
            ActionKind::Protected => protected.push(item),
        }
    }

    let mut usually_safe_bytes: u64 = 0;
    let mut safe_with_catch_bytes: u64 = 0;
    let mut official_method_bytes: u64 = 0;
    let mut protected_bytes: u64 = 0;
    let mut recommendations = Vec::new();

    for item in dedup_bucket(reclaimable) {
        if item.label == "usually safe to remove" {
            usually_safe_bytes = usually_safe_bytes.saturating_add(item.folder.unique_bytes);
        } else if item.label == "safe with a catch" {
            safe_with_catch_bytes = safe_with_catch_bytes.saturating_add(item.folder.unique_bytes);
        }
        recommendations.push(item.into_recommendation());
    }

    for item in dedup_bucket(official) {
        official_method_bytes = official_method_bytes.saturating_add(item.folder.unique_bytes);
        if show_all {
            recommendations.push(item.into_recommendation());
        }
    }

    for item in dedup_bucket(protected) {
        protected_bytes = protected_bytes.saturating_add(item.folder.unique_bytes);
        if show_all {
            recommendations.push(item.into_recommendation());
        }
    }

    recommendations.sort_by(|a, b| {
        b.unique_bytes
            .cmp(&a.unique_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    recommendations.truncate(top);

    RecommendationReport {
        scan_root: scan_root.to_string(),
        dry_run: true,
        suggested_target_drive,
        suggested_target_free_bytes,
        usually_safe_bytes,
        safe_with_catch_bytes,
        official_method_bytes,
        protected_bytes,
        recommendations,
    }
}

/// Collapse nested parent->child chains where a strictly deeper descendant holds at least
/// 95% of the parent's `unique_bytes`, preserving branching folders and descending order.
pub fn collapse_single_child_chains(folders: &[FolderSummary], top: usize) -> Vec<FolderSummary> {
    let norms: Vec<String> = folders
        .iter()
        .map(|f| normalize_for_match(&f.path))
        .collect();

    let mut out = Vec::new();
    for (i, parent) in folders.iter().enumerate() {
        if out.len() >= top {
            break;
        }
        let threshold = parent.unique_bytes.saturating_mul(95) / 100;
        let dominated_by_descendant = parent.unique_bytes > 0
            && folders.iter().enumerate().any(|(j, child)| {
                i != j
                    && child.unique_bytes >= threshold
                    && is_strict_descendant(&norms[j], &norms[i])
            });
        if !dominated_by_descendant {
            out.push(parent.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(
        mount: &str,
        drive_type: &str,
        filesystem: Option<&str>,
        free_bytes: Option<u64>,
        error: Option<&str>,
    ) -> DriveInfo {
        DriveInfo {
            mount: mount.to_string(),
            drive_type: drive_type.to_string(),
            filesystem: filesystem.map(str::to_string),
            volume_label: None,
            total_bytes: free_bytes,
            used_bytes: Some(0),
            free_bytes,
            error: error.map(str::to_string),
        }
    }

    fn folder(path: &str, unique_bytes: u64) -> FolderSummary {
        FolderSummary {
            path: path.to_string(),
            logical_bytes: unique_bytes,
            unique_bytes,
            file_count: 1,
            risk_label: "unknown",
            rule_id: None,
        }
    }

    fn folder_with_rule(
        path: &str,
        unique_bytes: u64,
        risk_label: &'static str,
        rule_id: Option<&'static str>,
    ) -> FolderSummary {
        FolderSummary {
            path: path.to_string(),
            logical_bytes: unique_bytes,
            unique_bytes,
            file_count: 1,
            risk_label,
            rule_id,
        }
    }

    #[test]
    fn pick_target_drive_filters_source_and_ineligible() {
        let drives = vec![
            drive(r"C:\", "fixed", Some("NTFS"), Some(900), None),
            drive(r"D:\", "fixed", Some("exFAT"), Some(800), None),
            drive(r"E:\", "removable", Some("NTFS"), Some(700), None),
            drive(r"F:\", "fixed", Some("NTFS"), Some(600), Some("offline")),
            drive(r"G:\", "fixed", Some("NTFS"), Some(300), None),
            drive(r"H:\", "fixed", Some("ntfs"), Some(500), None),
        ];
        assert_eq!(
            pick_target_drive(r"\\?\C:\Users\alice", &drives),
            Some((r"H:\".to_string(), 500))
        );
        assert_eq!(
            pick_target_drive(
                r"H:\data",
                &[drive(r"H:\", "fixed", Some("NTFS"), Some(500), None)]
            ),
            None
        );
    }

    #[test]
    fn build_recommendations_dedups_per_bucket_and_respects_show_all() {
        let drives = vec![
            drive(r"C:\", "fixed", Some("NTFS"), Some(100), None),
            drive(r"D:\", "fixed", Some("NTFS"), Some(5_000), None),
        ];
        let matched = vec![
            folder(r"C:\Users\alice\AppData\Local\Temp", 1_000),
            folder(r"C:\Users\alice\AppData\Local\Temp\sub", 400),
            folder(r"C:\Users\alice\Downloads", 2_000),
            folder_with_rule(
                r"D:\src\offload\target",
                3_000,
                "safe with a catch",
                Some("dev-cargo-target"),
            ),
            folder(r"C:\Windows", 10_000),
            folder(r"C:\Windows\Logs", 1_500),
            folder(r"C:\Windows\System32", 6_000),
            folder(r"C:\Windows\System32\drivers", 2_500),
            folder(r"D:\UnknownWork", 99_000),
        ];

        // Default (show_all = false): hides OfficialMethod/Protected, keeps all totals,
        // and passes contextual dev-cargo-target through lookup_rule.
        let actionable = build_recommendations(r"C:\", &matched, &drives, 10, false);
        assert!(actionable.dry_run);
        assert_eq!(actionable.suggested_target_drive.as_deref(), Some(r"D:\"));
        assert_eq!(actionable.suggested_target_free_bytes, Some(5_000));
        assert_eq!(actionable.usually_safe_bytes, 1_000);
        assert_eq!(actionable.safe_with_catch_bytes, 5_000);
        assert_eq!(actionable.official_method_bytes, 10_000);
        assert_eq!(actionable.protected_bytes, 6_000);
        assert_eq!(actionable.recommendations.len(), 3);
        assert!(actionable
            .recommendations
            .iter()
            .all(|r| matches!(r.action_kind, ActionKind::Cleanable | ActionKind::Movable)));
        assert_eq!(actionable.recommendations[0].path, r"D:\src\offload\target");
        assert_eq!(actionable.recommendations[0].rule_id, "dev-cargo-target");

        // show_all = true with top = 1: includes OfficialMethod/Protected before truncating.
        let all = build_recommendations(r"C:\", &matched, &drives, 1, true);
        assert_eq!(all.usually_safe_bytes, 1_000);
        assert_eq!(all.safe_with_catch_bytes, 5_000);
        assert_eq!(all.official_method_bytes, 10_000);
        assert_eq!(all.protected_bytes, 6_000);
        assert_eq!(all.recommendations.len(), 1);
        assert_eq!(all.recommendations[0].path, r"C:\Windows");
    }

    #[test]
    fn collapse_single_child_chains_collapses_linear_chain_and_keeps_branches() {
        let folders = vec![
            folder(r"C:\Users", 1_000),
            folder(r"C:\Users\alice", 990),
            folder(r"C:\Users\alice\AppData", 970),
            folder(r"C:\Users\alice\AppData\Local", 960),
            folder(r"C:\Users\alice\AppData\Local\Temp", 500),
            folder(r"C:\Users\alice\AppData\Local\Cargo", 460),
            folder(r"C:\Users\alice\Documents", 30),
            folder(r"C:\Users\alice2", 20),
        ];

        let collapsed = collapse_single_child_chains(&folders, 10);
        let paths: Vec<&str> = collapsed.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                r"C:\Users\alice\AppData\Local",
                r"C:\Users\alice\AppData\Local\Temp",
                r"C:\Users\alice\AppData\Local\Cargo",
                r"C:\Users\alice\Documents",
                r"C:\Users\alice2",
            ]
        );
        assert_eq!(collapse_single_child_chains(&folders, 2).len(), 2);
    }
}
