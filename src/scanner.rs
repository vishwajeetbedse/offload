#![forbid(unsafe_code)]

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use rustc_hash::FxHashSet;
use serde::Serialize;

use crate::rules::{classify_path, ActionKind, Classification, Classifier};

// Windows file attribute flags (winnt.h)
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

const CLOUD_PLACEHOLDER_MASK: u32 =
    FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

// Windows reparse tags (winnt.h)
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003; // junction / mount point
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C; // symlink
const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;
const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReparseKind {
    Junction,
    Symlink,
    Cloud,
    Other,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanError {
    pub path: String,
    pub code: Option<i32>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderSummary {
    pub path: String,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
    pub file_count: u64,
    pub risk_label: &'static str,
    pub rule_id: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub root: String,
    pub elapsed_seconds: f64,
    pub check_hardlinks: bool,
    pub file_count: u64,
    pub dir_count: u64,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
    pub local_bytes: u64,
    pub cloud_placeholder_count: u64,
    pub cloud_placeholder_bytes: u64,
    pub junction_count: u64,
    pub symlink_count: u64,
    pub other_reparse_count: u64,
    pub hardlink_duplicate_count: u64,
    pub hardlink_saved_bytes: u64,
    pub error_count: u64,
    pub errors_truncated: bool,
    pub errors: Vec<ScanError>,
    pub root_risk_label: &'static str,
    pub root_rule_id: Option<&'static str>,
    pub top_folders: Vec<FolderSummary>,
    #[serde(skip)]
    pub matched_folders: Vec<FolderSummary>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub top: usize,
    pub check_hardlinks: bool,
    pub threads: Option<usize>,
    pub max_errors: usize,
    pub collapse: bool,
    pub collect_matches: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            top: 20,
            check_hardlinks: true,
            threads: None,
            max_errors: 1000,
            collapse: false,
            collect_matches: false,
        }
    }
}

pub fn to_extended_path(path: &str) -> String {
    if path.starts_with(r"\\.\") {
        return path.to_string();
    }
    let stripped = strip_extended_path(path);
    let abs = std::path::absolute(Path::new(&stripped))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| stripped.to_string());
    let lower = abs.to_ascii_lowercase();
    if lower.starts_with(r"\\?\") {
        return abs;
    }
    if let Some(unc) = abs.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else {
        format!(r"\\?\{abs}")
    }
}

pub fn strip_extended_path(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    if lower.starts_with(r"\\?\unc\") {
        format!(r"\\{}", &path[8..])
    } else if lower.starts_with(r"\\?\") {
        path[4..].to_string()
    } else {
        path.to_string()
    }
}

pub fn is_cloud_placeholder(attributes: u32) -> bool {
    (attributes & CLOUD_PLACEHOLDER_MASK) != 0
}

pub fn is_cloud_reparse_tag(reparse_tag: u32) -> bool {
    (reparse_tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD
}

pub fn classify_reparse(attributes: u32, reparse_tag: u32) -> Option<ReparseKind> {
    if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
        return None;
    }
    if reparse_tag == IO_REPARSE_TAG_MOUNT_POINT {
        Some(ReparseKind::Junction)
    } else if reparse_tag == IO_REPARSE_TAG_SYMLINK {
        Some(ReparseKind::Symlink)
    } else if is_cloud_reparse_tag(reparse_tag) {
        Some(ReparseKind::Cloud)
    } else {
        Some(ReparseKind::Other)
    }
}

#[derive(Debug)]
struct DirNode {
    path_display: String,
    parent: Option<usize>,
    own_logical: u64,
    own_unique: u64,
    own_files: u64,
}

#[derive(Debug)]
struct HardlinkCandidate {
    dir_id: usize,
    volume_serial: u32,
    file_id: u64,
    size: u64,
}

struct SharedState {
    nodes: Mutex<Vec<DirNode>>,
    hardlinks: Mutex<Vec<HardlinkCandidate>>,
    errors: Mutex<Vec<ScanError>>,
    max_errors: usize,
    check_hardlinks: bool,
    file_count: AtomicU64,
    logical_bytes: AtomicU64,
    local_bytes: AtomicU64,
    cloud_placeholder_count: AtomicU64,
    cloud_placeholder_bytes: AtomicU64,
    junction_count: AtomicU64,
    symlink_count: AtomicU64,
    other_reparse_count: AtomicU64,
    error_count: AtomicU64,
}

impl SharedState {
    fn record_error(&self, path_ext: &str, err: &io::Error) {
        let prev = self.error_count.fetch_add(1, Ordering::Relaxed);
        if prev >= self.max_errors as u64 {
            return;
        }
        let path = strip_extended_path(path_ext);
        let code = err.raw_os_error();
        let message = err.to_string();
        let mut errs = self.errors.lock().unwrap_or_else(|p| p.into_inner());
        if errs.len() < self.max_errors {
            errs.push(ScanError {
                path,
                code,
                message,
            });
        }
    }
}

#[cfg(windows)]
fn join_ext(dir_ext: &str, name: &str) -> String {
    if dir_ext.ends_with('\\') {
        format!("{dir_ext}{name}")
    } else {
        format!("{dir_ext}\\{name}")
    }
}

#[cfg(windows)]
fn scan_dir_worker<'scope>(
    scope: &rayon::Scope<'scope>,
    ext_dir: String,
    parent: Option<usize>,
    shared: &'scope SharedState,
) {
    // Allocate `my_id` BEFORE spawning any child so `child_id > parent_id` always holds.
    let path_display = strip_extended_path(&ext_dir);
    let my_id = {
        let mut nodes = shared.nodes.lock().unwrap_or_else(|p| p.into_inner());
        let id = nodes.len();
        nodes.push(DirNode {
            path_display,
            parent,
            own_logical: 0,
            own_unique: 0,
            own_files: 0,
        });
        id
    };

    let entries = match crate::win32::read_dir_basic(&ext_dir) {
        Ok(e) => e,
        Err(err) => {
            shared.record_error(&ext_dir, &err);
            return;
        }
    };

    let mut own_logical = 0u64;
    let mut own_unique = 0u64;
    let mut own_local = 0u64;
    let mut own_files = 0u64;
    let mut cloud_count = 0u64;
    let mut cloud_bytes = 0u64;
    let mut junc_count = 0u64;
    let mut sym_count = 0u64;
    let mut other_count = 0u64;
    let mut subdirs: Vec<String> = Vec::new();
    let mut local_hardlinks: Vec<HardlinkCandidate> = Vec::new();

    for entry in entries {
        let reparse = classify_reparse(entry.attributes, entry.reparse_tag);
        let is_cloud_reparse = matches!(reparse, Some(ReparseKind::Cloud));
        if let Some(kind) = reparse {
            if !is_cloud_reparse {
                match kind {
                    ReparseKind::Junction => junc_count += 1,
                    ReparseKind::Symlink => sym_count += 1,
                    ReparseKind::Other => other_count += 1,
                    ReparseKind::Cloud => {}
                }
                continue;
            }
        }

        let child_ext = join_ext(&ext_dir, &entry.name);
        if entry.is_dir {
            // Do not enumerate un-materialized cloud-only directories.
            if is_cloud_placeholder(entry.attributes) {
                cloud_count += 1;
            } else {
                subdirs.push(child_ext);
            }
            continue;
        }

        own_files += 1;
        own_logical += entry.size;

        // Never open or inspect handles on cloud placeholders.
        if is_cloud_placeholder(entry.attributes) {
            cloud_count += 1;
            cloud_bytes += entry.size;
            own_unique += entry.size;
            continue;
        }

        if shared.check_hardlinks && !is_cloud_reparse {
            match crate::win32::file_link_info(&child_ext) {
                Ok(info) => {
                    if info.n_links > 1 && info.file_id != 0 {
                        local_hardlinks.push(HardlinkCandidate {
                            dir_id: my_id,
                            volume_serial: info.volume_serial,
                            file_id: info.file_id,
                            size: entry.size,
                        });
                        continue;
                    }
                }
                Err(err) => {
                    shared.record_error(&child_ext, &err);
                }
            }
        }

        own_unique += entry.size;
        own_local += entry.size;
    }

    {
        let mut nodes = shared.nodes.lock().unwrap_or_else(|p| p.into_inner());
        let node = &mut nodes[my_id];
        node.own_logical = own_logical;
        node.own_unique = own_unique;
        node.own_files = own_files;
    }

    if !local_hardlinks.is_empty() {
        let mut hl = shared.hardlinks.lock().unwrap_or_else(|p| p.into_inner());
        hl.extend(local_hardlinks);
    }

    if own_files > 0 {
        shared.file_count.fetch_add(own_files, Ordering::Relaxed);
        shared
            .logical_bytes
            .fetch_add(own_logical, Ordering::Relaxed);
    }
    if own_local > 0 {
        shared.local_bytes.fetch_add(own_local, Ordering::Relaxed);
    }
    if cloud_count > 0 {
        shared
            .cloud_placeholder_count
            .fetch_add(cloud_count, Ordering::Relaxed);
        shared
            .cloud_placeholder_bytes
            .fetch_add(cloud_bytes, Ordering::Relaxed);
    }
    if junc_count > 0 {
        shared
            .junction_count
            .fetch_add(junc_count, Ordering::Relaxed);
    }
    if sym_count > 0 {
        shared.symlink_count.fetch_add(sym_count, Ordering::Relaxed);
    }
    if other_count > 0 {
        shared
            .other_reparse_count
            .fetch_add(other_count, Ordering::Relaxed);
    }

    for sub in subdirs {
        scope.spawn(move |s| scan_dir_worker(s, sub, Some(my_id), shared));
    }
}

#[cfg(windows)]
pub fn scan_path(root: &str, options: &ScanOptions) -> io::Result<ScanResult> {
    let start = Instant::now();
    let root_ext = to_extended_path(root);
    let root_display = strip_extended_path(&root_ext);

    let is_dir = crate::win32::root_is_dir(&root_ext)?;
    if !is_dir {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("Path is not a directory: {root_display}"),
        ));
    }

    let shared = SharedState {
        nodes: Mutex::new(Vec::new()),
        hardlinks: Mutex::new(Vec::new()),
        errors: Mutex::new(Vec::new()),
        max_errors: options.max_errors,
        check_hardlinks: options.check_hardlinks,
        file_count: AtomicU64::new(0),
        logical_bytes: AtomicU64::new(0),
        local_bytes: AtomicU64::new(0),
        cloud_placeholder_count: AtomicU64::new(0),
        cloud_placeholder_bytes: AtomicU64::new(0),
        junction_count: AtomicU64::new(0),
        symlink_count: AtomicU64::new(0),
        other_reparse_count: AtomicU64::new(0),
        error_count: AtomicU64::new(0),
    };

    if let Some(threads) = options.threads {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads.max(1))
            .build()
            .map_err(|e| io::Error::other(e.to_string()))?;
        pool.scope(|s| scan_dir_worker(s, root_ext.clone(), None, &shared));
    } else {
        rayon::scope(|s| scan_dir_worker(s, root_ext.clone(), None, &shared));
    }

    let mut nodes = shared.nodes.into_inner().unwrap_or_else(|p| p.into_inner());
    let mut hardlinks = shared
        .hardlinks
        .into_inner()
        .unwrap_or_else(|p| p.into_inner());
    let errors = shared
        .errors
        .into_inner()
        .unwrap_or_else(|p| p.into_inner());

    // Deterministic hard-link deduplication sorted by directory path.
    let mut hardlink_duplicate_count = 0u64;
    let mut hardlink_saved_bytes = 0u64;
    let mut local_bytes = shared.local_bytes.load(Ordering::Relaxed);

    if !hardlinks.is_empty() {
        hardlinks.sort_unstable_by(|a, b| {
            nodes[a.dir_id]
                .path_display
                .cmp(&nodes[b.dir_id].path_display)
                .then_with(|| a.volume_serial.cmp(&b.volume_serial))
                .then_with(|| a.file_id.cmp(&b.file_id))
        });

        let mut seen: FxHashSet<(u32, u64)> = FxHashSet::default();
        for h in hardlinks {
            if seen.insert((h.volume_serial, h.file_id)) {
                nodes[h.dir_id].own_unique += h.size;
                local_bytes += h.size;
            } else {
                hardlink_duplicate_count += 1;
                hardlink_saved_bytes += h.size;
            }
        }
    }

    let dir_count = nodes.len() as u64;
    let mut incl_logical = vec![0u64; nodes.len()];
    let mut incl_unique = vec![0u64; nodes.len()];
    let mut incl_files = vec![0u64; nodes.len()];

    for i in (0..nodes.len()).rev() {
        incl_logical[i] += nodes[i].own_logical;
        incl_unique[i] += nodes[i].own_unique;
        incl_files[i] += nodes[i].own_files;
        if let Some(parent) = nodes[i].parent {
            incl_logical[parent] += incl_logical[i];
            incl_unique[parent] += incl_unique[i];
            incl_files[parent] += incl_files[i];
        }
    }

    let total_unique = if nodes.is_empty() { 0 } else { incl_unique[0] };
    let total_logical = shared.logical_bytes.load(Ordering::Relaxed);

    // Collect subfolder indices (skip index 0 = root) and sort descending by unique bytes.
    let mut indices: Vec<usize> = (1..nodes.len()).collect();
    indices.sort_unstable_by(|&a, &b| {
        incl_unique[b]
            .cmp(&incl_unique[a])
            .then_with(|| incl_logical[b].cmp(&incl_logical[a]))
            .then_with(|| nodes[a].path_display.cmp(&nodes[b].path_display))
    });

    let collapse_limit = if options.collapse {
        options.top.saturating_mul(10).max(200)
    } else {
        options.top
    };

    let build_top = |classify_fn: &dyn Fn(&str) -> Classification| -> Vec<FolderSummary> {
        indices
            .iter()
            .take(collapse_limit)
            .map(|&i| {
                let path = nodes[i].path_display.clone();
                let cls = classify_fn(&path);
                FolderSummary {
                    path,
                    logical_bytes: incl_logical[i],
                    unique_bytes: incl_unique[i],
                    file_count: incl_files[i],
                    risk_label: cls.label,
                    rule_id: cls.rule_id,
                }
            })
            .collect()
    };

    let (root_cls, top_candidates, matched_folders) = if options.collect_matches {
        const BUCKET_RECLAIMABLE: u8 = 1;
        const BUCKET_OFFICIAL: u8 = 2;
        const BUCKET_PROTECTED: u8 = 4;

        let classifier = Classifier::from_env();
        let root_cls = classifier.classify(&root_display);
        let top_candidates = build_top(&|p| classifier.classify(p));

        let mut ancestor_mask = vec![0u8; nodes.len()];
        let mut matched_folders = Vec::new();
        for i in 0..nodes.len() {
            let parent_mask = nodes[i].parent.map_or(0, |p| ancestor_mask[p]);
            if (parent_mask & BUCKET_PROTECTED) != 0 {
                ancestor_mask[i] = parent_mask;
                continue;
            }
            let cls = if i == 0 {
                root_cls.clone()
            } else {
                classifier.classify(&nodes[i].path_display)
            };
            let bucket_bit = match cls.action_kind {
                ActionKind::Cleanable | ActionKind::Movable => BUCKET_RECLAIMABLE,
                ActionKind::OfficialMethod => BUCKET_OFFICIAL,
                ActionKind::Protected => BUCKET_PROTECTED,
                ActionKind::Unknown => 0,
            };
            if bucket_bit != 0 && cls.rule_id.is_some() && (parent_mask & bucket_bit) == 0 {
                matched_folders.push(FolderSummary {
                    path: nodes[i].path_display.clone(),
                    logical_bytes: incl_logical[i],
                    unique_bytes: incl_unique[i],
                    file_count: incl_files[i],
                    risk_label: cls.label,
                    rule_id: cls.rule_id,
                });
            }
            ancestor_mask[i] = parent_mask | bucket_bit;
        }
        matched_folders.sort_unstable_by(|a, b| {
            b.unique_bytes
                .cmp(&a.unique_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });

        (root_cls, top_candidates, matched_folders)
    } else {
        let root_cls = classify_path(&root_display);
        let top_candidates = build_top(&classify_path);
        (root_cls, top_candidates, Vec::new())
    };

    let top_folders = if options.collapse {
        crate::recommend::collapse_single_child_chains(&top_candidates, options.top)
    } else {
        top_candidates
    };
    let error_count = shared.error_count.load(Ordering::Relaxed);

    Ok(ScanResult {
        root: root_display,
        elapsed_seconds: start.elapsed().as_secs_f64(),
        check_hardlinks: options.check_hardlinks,
        file_count: shared.file_count.load(Ordering::Relaxed),
        dir_count,
        logical_bytes: total_logical,
        unique_bytes: total_unique,
        local_bytes,
        cloud_placeholder_count: shared.cloud_placeholder_count.load(Ordering::Relaxed),
        cloud_placeholder_bytes: shared.cloud_placeholder_bytes.load(Ordering::Relaxed),
        junction_count: shared.junction_count.load(Ordering::Relaxed),
        symlink_count: shared.symlink_count.load(Ordering::Relaxed),
        other_reparse_count: shared.other_reparse_count.load(Ordering::Relaxed),
        hardlink_duplicate_count,
        hardlink_saved_bytes,
        error_count,
        errors_truncated: error_count > errors.len() as u64,
        errors,
        root_risk_label: root_cls.label,
        root_rule_id: root_cls.rule_id,
        top_folders,
        matched_folders,
    })
}

#[cfg(not(windows))]
pub fn scan_path(_root: &str, _options: &ScanOptions) -> io::Result<ScanResult> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Offload scanner currently targets Windows only.",
    ))
}
