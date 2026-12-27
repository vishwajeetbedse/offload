#![forbid(unsafe_code)]

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

#[derive(Debug, Clone)]
pub struct TreeNode {
    pub id: usize,
    pub parent: Option<usize>,
    pub name: String,
    pub path: String,
    pub unique_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub risk_label: &'static str,
    pub rule_id: Option<&'static str>,
    pub children: Vec<usize>,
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
    #[serde(skip)]
    pub tree_nodes: Vec<TreeNode>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub top: usize,
    pub check_hardlinks: bool,
    pub threads: Option<usize>,
    pub max_errors: usize,
    pub collapse: bool,
    pub collect_matches: bool,
    pub collect_tree: bool,
    pub show_progress: bool,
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
            collect_tree: false,
            show_progress: false,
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
    is_cargo_target: bool,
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
    dir_count: AtomicU64,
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
fn process_dir_entries<F>(
    ext_dir: &str,
    my_id: usize,
    entries: Vec<crate::win32::RawDirEntry>,
    shared: &SharedState,
    link_info_fn: F,
) -> Vec<(String, bool)>
where
    F: Fn(&str) -> io::Result<crate::win32::FileLinkInfo>,
{
    let has_cargo_toml = entries
        .iter()
        .any(|e| !e.is_dir && e.name.eq_ignore_ascii_case("Cargo.toml"));

    let mut own_logical = 0u64;
    let mut own_unique = 0u64;
    let mut own_local = 0u64;
    let mut own_files = 0u64;
    let mut cloud_count = 0u64;
    let mut cloud_bytes = 0u64;
    let mut junc_count = 0u64;
    let mut sym_count = 0u64;
    let mut other_count = 0u64;
    let mut subdirs: Vec<(String, bool)> = Vec::new();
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

        let child_ext = join_ext(ext_dir, &entry.name);
        if entry.is_dir {
            // Do not enumerate un-materialized cloud-only directories.
            if is_cloud_placeholder(entry.attributes) {
                cloud_count += 1;
            } else {
                let is_target = has_cargo_toml && entry.name.eq_ignore_ascii_case("target");
                subdirs.push((child_ext, is_target));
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
            match link_info_fn(&child_ext) {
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

    subdirs
}

#[cfg(windows)]
fn scan_dir_worker<'scope>(
    scope: &rayon::Scope<'scope>,
    ext_dir: String,
    parent: Option<usize>,
    is_cargo_target: bool,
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
            is_cargo_target,
            own_logical: 0,
            own_unique: 0,
            own_files: 0,
        });
        id
    };
    shared.dir_count.fetch_add(1, Ordering::Relaxed);

    let entries = match crate::win32::read_dir_basic(&ext_dir) {
        Ok(e) => e,
        Err(err) => {
            shared.record_error(&ext_dir, &err);
            return;
        }
    };

    let subdirs = process_dir_entries(
        &ext_dir,
        my_id,
        entries,
        shared,
        crate::win32::file_link_info,
    );

    for (sub, child_is_cargo_target) in subdirs {
        scope.spawn(move |s| scan_dir_worker(s, sub, Some(my_id), child_is_cargo_target, shared));
    }
}

#[cfg(windows)]
fn classify_node(
    path: &str,
    is_cargo_target: bool,
    classify_fn: &dyn Fn(&str) -> Classification,
) -> Classification {
    let cls = classify_fn(path);
    if is_cargo_target && cls.action_kind == ActionKind::Unknown {
        if let Some(spec) = crate::rules::lookup_rule("dev-cargo-target") {
            return Classification {
                label: spec.label,
                rule_id: Some(spec.rule_id),
                reason: spec.reason,
                action_kind: spec.action_kind,
                method: spec.method,
            };
        }
    }
    cls
}

#[cfg(windows)]
struct DoneGuard<'a>(&'a AtomicBool);

#[cfg(windows)]
impl Drop for DoneGuard<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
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
        dir_count: AtomicU64::new(0),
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

    let custom_pool = if let Some(threads) = options.threads {
        Some(
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads.max(1))
                .build()
                .map_err(|e| io::Error::other(e.to_string()))?,
        )
    } else {
        None
    };

    let done = AtomicBool::new(false);
    std::thread::scope(|t| {
        let progress_handle = options.show_progress.then(|| {
            t.spawn(|| {
                use std::io::Write;
                let mut stderr = io::stderr();
                let mut max_len = 0usize;
                while !done.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    if done.load(Ordering::Relaxed) {
                        break;
                    }
                    let files = shared.file_count.load(Ordering::Relaxed);
                    let dirs = shared.dir_count.load(Ordering::Relaxed);
                    let line = format!("Scanning... {files} files / {dirs} folders");
                    max_len = max_len.max(line.len());
                    let _ = write!(stderr, "\r{line}");
                    let _ = stderr.flush();
                }
                if max_len > 0 {
                    let _ = write!(stderr, "\r{}\r", " ".repeat(max_len));
                    let _ = stderr.flush();
                }
            })
        });
        let _guard = DoneGuard(&done);

        if let Some(pool) = &custom_pool {
            pool.scope(|s| scan_dir_worker(s, root_ext.clone(), None, false, &shared));
        } else {
            rayon::scope(|s| scan_dir_worker(s, root_ext.clone(), None, false, &shared));
        }

        done.store(true, Ordering::Relaxed);
        if let Some(handle) = progress_handle {
            let _ = handle.join();
        }
    });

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
                let cls = classify_node(&path, nodes[i].is_cargo_target, classify_fn);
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

    let shared_classifier = if options.collect_matches || options.collect_tree {
        Some(Classifier::from_env())
    } else {
        None
    };

    let (root_cls, top_candidates, matched_folders) = if options.collect_matches {
        const BUCKET_RECLAIMABLE: u8 = 1;
        const BUCKET_OFFICIAL: u8 = 2;
        const BUCKET_PROTECTED: u8 = 4;

        let classifier = shared_classifier.as_ref().expect("initialized above");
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
                classify_node(&nodes[i].path_display, nodes[i].is_cargo_target, &|p| {
                    classifier.classify(p)
                })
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

    let tree_nodes = if options.collect_tree {
        let classifier = shared_classifier.as_ref().expect("initialized above");
        let mut incl_dirs = vec![0u64; nodes.len()];
        let mut children_of: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
        for i in (0..nodes.len()).rev() {
            if let Some(parent) = nodes[i].parent {
                incl_dirs[parent] += incl_dirs[i] + 1;
                children_of[parent].push(i);
            }
        }
        for ch in &mut children_of {
            ch.sort_unstable_by(|&a, &b| {
                incl_unique[b]
                    .cmp(&incl_unique[a])
                    .then_with(|| incl_logical[b].cmp(&incl_logical[a]))
                    .then_with(|| nodes[a].path_display.cmp(&nodes[b].path_display))
            });
        }
        nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let cls = if i == 0 {
                    root_cls.clone()
                } else {
                    classify_node(&n.path_display, n.is_cargo_target, &|p| {
                        classifier.classify(p)
                    })
                };
                let name = if i == 0 {
                    n.path_display.clone()
                } else {
                    let trimmed = n.path_display.trim_end_matches('\\');
                    trimmed.rsplit('\\').next().unwrap_or(trimmed).to_string()
                };
                TreeNode {
                    id: i,
                    parent: n.parent,
                    name,
                    path: n.path_display.clone(),
                    unique_bytes: incl_unique[i],
                    logical_bytes: incl_logical[i],
                    file_count: incl_files[i],
                    dir_count: incl_dirs[i],
                    risk_label: cls.label,
                    rule_id: cls.rule_id,
                    children: std::mem::take(&mut children_of[i]),
                }
            })
            .collect()
    } else {
        Vec::new()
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
        tree_nodes,
    })
}

#[cfg(not(windows))]
pub fn scan_path(_root: &str, _options: &ScanOptions) -> io::Result<ScanResult> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Offload scanner currently targets Windows only.",
    ))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn make_shared(max_errors: usize, check_hardlinks: bool) -> SharedState {
        let nodes = vec![DirNode {
            path_display: r"C:\Fixture".to_string(),
            parent: None,
            is_cargo_target: false,
            own_logical: 0,
            own_unique: 0,
            own_files: 0,
        }];
        SharedState {
            nodes: Mutex::new(nodes),
            hardlinks: Mutex::new(Vec::new()),
            errors: Mutex::new(Vec::new()),
            max_errors,
            check_hardlinks,
            dir_count: AtomicU64::new(1),
            file_count: AtomicU64::new(0),
            logical_bytes: AtomicU64::new(0),
            local_bytes: AtomicU64::new(0),
            cloud_placeholder_count: AtomicU64::new(0),
            cloud_placeholder_bytes: AtomicU64::new(0),
            junction_count: AtomicU64::new(0),
            symlink_count: AtomicU64::new(0),
            other_reparse_count: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
        }
    }

    fn raw_file(
        name: &str,
        size: u64,
        attributes: u32,
        reparse_tag: u32,
    ) -> crate::win32::RawDirEntry {
        crate::win32::RawDirEntry {
            name: name.to_string(),
            is_dir: false,
            size,
            attributes,
            reparse_tag,
        }
    }

    fn raw_dir(name: &str, attributes: u32, reparse_tag: u32) -> crate::win32::RawDirEntry {
        crate::win32::RawDirEntry {
            name: name.to_string(),
            is_dir: true,
            size: 0,
            attributes,
            reparse_tag,
        }
    }

    #[test]
    fn max_errors_truncates_samples_while_counting_all() {
        let shared = make_shared(2, true);
        let entries = (0..5)
            .map(|i| raw_file(&format!("f{i}.bin"), 10, 0, 0))
            .collect();
        process_dir_entries(r"\\?\C:\Fixture", 0, entries, &shared, |_| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
        });

        let error_count = shared.error_count.load(Ordering::Relaxed);
        let errors = shared.errors.into_inner().unwrap();
        assert_eq!(error_count, 5);
        assert_eq!(errors.len(), 2);
        assert!(error_count > errors.len() as u64);
    }

    #[test]
    fn link_info_error_records_error_and_keeps_file_totals() {
        let shared = make_shared(10, true);
        let entries = vec![raw_file("locked.bin", 1234, 0, 0)];
        process_dir_entries(r"\\?\C:\Fixture", 0, entries, &shared, |_| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked"))
        });

        assert_eq!(shared.error_count.load(Ordering::Relaxed), 1);
        assert_eq!(shared.file_count.load(Ordering::Relaxed), 1);
        assert_eq!(shared.logical_bytes.load(Ordering::Relaxed), 1234);
        assert_eq!(shared.local_bytes.load(Ordering::Relaxed), 1234);
        let nodes = shared.nodes.into_inner().unwrap();
        assert_eq!(nodes[0].own_unique, 1234);
    }

    #[test]
    fn cloud_placeholders_and_cloud_reparse_never_invoke_link_info_and_cloud_dir_not_descended() {
        let shared = make_shared(10, true);
        let link_calls = AtomicUsize::new(0);
        let entries = vec![
            raw_file("offline.bin", 500, FILE_ATTRIBUTE_OFFLINE, 0),
            raw_file(
                "onedrive.bin",
                700,
                FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
                0x9000_001A,
            ),
            raw_file(
                "hydrated_cloud.bin",
                300,
                FILE_ATTRIBUTE_REPARSE_POINT,
                0x9000_001A,
            ),
            raw_dir("CloudOnlyDir", FILE_ATTRIBUTE_RECALL_ON_OPEN, 0),
        ];

        let subdirs = process_dir_entries(r"\\?\C:\Fixture", 0, entries, &shared, |_| {
            link_calls.fetch_add(1, Ordering::Relaxed);
            Ok(crate::win32::FileLinkInfo {
                volume_serial: 1,
                file_id: 1,
                n_links: 1,
            })
        });

        assert_eq!(link_calls.load(Ordering::Relaxed), 0);
        assert!(subdirs.is_empty());
        assert_eq!(shared.cloud_placeholder_count.load(Ordering::Relaxed), 3);
        assert_eq!(shared.cloud_placeholder_bytes.load(Ordering::Relaxed), 1200);
        assert_eq!(shared.file_count.load(Ordering::Relaxed), 3);
        assert_eq!(shared.logical_bytes.load(Ordering::Relaxed), 1500);
        assert_eq!(shared.local_bytes.load(Ordering::Relaxed), 300);
    }

    #[test]
    fn cargo_toml_marks_sibling_target_dir_only() {
        let shared_with = make_shared(10, false);
        let subdirs_with = process_dir_entries(
            r"\\?\C:\Repo",
            0,
            vec![
                raw_file("Cargo.toml", 50, 0, 0),
                raw_dir("target", 0, 0),
                raw_dir("src", 0, 0),
            ],
            &shared_with,
            |_| unreachable!(),
        );
        assert_eq!(
            subdirs_with,
            vec![
                (r"\\?\C:\Repo\target".to_string(), true),
                (r"\\?\C:\Repo\src".to_string(), false),
            ]
        );

        let shared_without = make_shared(10, false);
        let subdirs_without = process_dir_entries(
            r"\\?\C:\Other",
            0,
            vec![raw_dir("target", 0, 0)],
            &shared_without,
            |_| unreachable!(),
        );
        assert_eq!(
            subdirs_without,
            vec![(r"\\?\C:\Other\target".to_string(), false)]
        );
    }

    #[test]
    fn collect_tree_populates_hierarchy_and_sorts_children() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let big = tmp.path().join("big");
        let small = tmp.path().join("small");
        let nested = big.join("nested");
        std::fs::create_dir_all(&nested).expect("mkdir big/nested");
        std::fs::create_dir_all(&small).expect("mkdir small");
        std::fs::write(nested.join("a.bin"), vec![0u8; 4096]).expect("write a.bin");
        std::fs::write(small.join("b.bin"), vec![0u8; 128]).expect("write b.bin");

        let root_str = tmp.path().to_string_lossy().to_string();
        let off = scan_path(
            &root_str,
            &ScanOptions {
                collect_tree: false,
                ..Default::default()
            },
        )
        .expect("scan without tree");
        assert!(off.tree_nodes.is_empty());

        let on = scan_path(
            &root_str,
            &ScanOptions {
                collect_tree: true,
                check_hardlinks: false,
                ..Default::default()
            },
        )
        .expect("scan with tree");
        assert_eq!(on.tree_nodes.len(), 4);
        let root = &on.tree_nodes[0];
        assert_eq!(root.id, 0);
        assert!(root.parent.is_none());
        assert_eq!(root.dir_count, 3);
        assert_eq!(root.children.len(), 2);
        let first_child = &on.tree_nodes[root.children[0]];
        let second_child = &on.tree_nodes[root.children[1]];
        assert_eq!(first_child.name, "big");
        assert_eq!(second_child.name, "small");
        assert!(first_child.unique_bytes > second_child.unique_bytes);
        assert_eq!(first_child.parent, Some(0));
        assert_eq!(first_child.dir_count, 1);
    }
}
