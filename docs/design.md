# Offload — Architecture & Design (`0.1.0`)

Concise design reference for the current Offload codebase. Earlier Milestone 0 specifications and the Python M1 baseline live in [docs/archive/](archive/).

## Architecture Split

- **Core engine (Rust, repo root):** native Windows scanning, drive reporting, deterministic classification, dry-run recommendations, declarative recipe planning, crash-safe journaling, and link-safe cleanup planning. Default CLI release binary (`offload.exe`) has zero runtime dependencies.
- **Desktop UI (`src/bin/offload-gui.rs`, optional `--features gui`):** thin read-only `eframe 0.29` shell over the core engine using an original Slate & Steel palette, hierarchical folder tree (`TreeNode`), drive overview sidebar, recommendations view, recipe dry-run planner, and safety taxonomy reference. Uses `#![forbid(unsafe_code)]` and `windows_subsystem = "windows"` in release builds.
- **Optional local explainer (`agent/`, Python 3.12+ stdlib only):** invokes `offload rules --json` and `offload recommend --json` via `shell=False`, indexes 29 static plain-language cards in in-memory SQLite FTS5 (all 25 Rust rule IDs + 4 concepts), and optionally connects to Ollama strictly over loopback (`127.0.0.1`/`::1`, pinned resolved `localhost` IP, no proxies, no redirects, 256 KiB cap, Unicode `Cc`/`Cf`/`Zl`/`Zp` + `<UNTRUSTED_DATA>` stripping, double allow-list validation).
- **Installer & Release (`installer/`, `.github/workflows/release.yml`):** per-user Inno Setup 6 installer (`PrivilegesRequired=lowest`, `{localappdata}\Programs\Offload`) with custom Slate & Steel banner/header BMPs and multi-resolution `offload.ico`, optional desktop shortcut and user `PATH` integration, portable x64 ZIP, and LF `SHA256SUMS.txt`. Release workflow splits `build` (`contents: read`) from tag-only `publish` (`contents: write`) and enforces `Cargo.toml` / git tag version parity.

## Module Layout

- `src/win32.rs` — **sole module allowed to use `unsafe`**. Wraps:
  - `GetLogicalDrives`, `GetDriveTypeW`, `GetVolumeInformationW`, `GetDiskFreeSpaceExW` (with RAII `SetThreadErrorMode`).
  - `FindFirstFileExW` (`FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH`) and `FindNextFileW`.
  - `CreateFileW` (`FILE_READ_ATTRIBUTES` only, `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`) and `GetFileInformationByHandle` for metadata-only link counts/file IDs.
  - Opt-in `#[cfg(feature = "live-os")]` module `live_os` for `HKCU\Environment`, `SHGetKnownFolderPath`/`SHSetKnownFolderPath`, and `CreateToolhelp32Snapshot` (excluded from default builds; tested on ephemeral `windows-latest` CI VMs via `tests/vm_verify.rs`).
- `src/drives.rs` (`#![forbid(unsafe_code)]`) — typed `DriveInfo`, `list_drives()`, binary-unit `format_bytes()`.
- `src/rules.rs` (`#![forbid(unsafe_code)]`) — 25 deterministic rules with the 5 exact labels (`unknown` default), `ActionKind`, `method`, `Classifier::from_env()`, and Windows path normalization (`\\?\`, `\\?\UNC\`, `.`/`..`).
- `src/recommend.rs` (`#![forbid(unsafe_code)]`) — dry-run recommendation engine (`dry_run: true`), best target drive selection, overlap deduplication per bucket, and `collapse_single_child_chains()`.
- `src/scanner.rs` (`#![forbid(unsafe_code)]`) — parallel `rayon::scope` directory traversal:
  - `child_id > parent_id` invariant for exact `O(dirs)` reverse-order rollup and cycle-free `TreeNode` construction (only allocated when `collect_tree == true`; `#[serde(skip)]` keeps JSON output unchanged).
  - Reuses a single `Classifier` across `collect_matches` and `collect_tree`.
  - Skips junctions, symlinks, and unknown reparse tags; detects Cloud Files reparse tags (`0x9000x01A`) and `OFFLINE` / `RECALL_*` flags without hydrating stubs.
  - Deterministic hard-link deduplication sorted by `(path, volume_serial, file_id)` using `FxHashSet`.
- `src/recipe.rs` (`#![forbid(unsafe_code)]`) — embedded TOML recipes (`recipes/downloads.toml`, `recipes/pip-cache.toml`, `recipes/ollama-models.toml`) with closed `#[serde(deny_unknown_fields)]` schemas.
- `src/journal.rs` (`#![forbid(unsafe_code)]`) — crash-safe atomic `.tmp` + `sync_all()` + `rename` JSON journal (`open_readonly()` for read-only inspection), including `TxStage::CleanedUp`.
- `src/migrator.rs` (`#![forbid(unsafe_code)]`) — 7-stage reversible move engine (`detect -> preflight -> copy -> verify -> switch over -> test -> offer cleanup`), deterministic `plan_sha256`, dual-tree SHA-256 verification, rollback error reporting, and fail-closed `PreviewSystemAdapter`.
- `src/cleanup.rs` (`#![forbid(unsafe_code)]`) — confirmed, link-safe cleanup planner (zero `remove_dir_all`), hard blocks on OS/Program Files/UNC/device/8.3/unknown paths, bottom-up `symlink_metadata` TOCTOU checks, hard-link accounting (`n_links == 1`), Stage 7 `build_tx_cleanup_plan`, and default `CleanupPolicy::LiveGated`.
- `src/cli.rs` (`#![forbid(unsafe_code)]`) — `clap` CLI, `--json` output, and `sanitize_text()` escaping C0/C1/DEL, bidi, ALM, and zero-width characters.
- `src/bin/offload-gui.rs` (`#![forbid(unsafe_code)]`) — virtualized tree view with cached row filtering across all depths, horizontal scrolling at minimum window width, strict column clipping, vector folder glyphs, sanitized OS strings, and read-only dry-run recipe preview.

## Known Limits

- **Gap vs Windows `Used`:** NTFS metadata, shadow copies, sparse/compressed allocation differences, cluster slack, and access-denied paths account for differences between `scan` totals and volume `used`.
- **ReFS 128-bit file IDs:** `BY_HANDLE_FILE_INFORMATION` returns 64-bit file IDs (exact on NTFS; switch to `GetFileInformationByHandleEx(FileIdInfo)` for ReFS).
- **Secondary OS installs:** `rules.rs` resolves `Windows` / `Program Files` from the running OS environment; secondary installs on other drives currently default to `unknown`.
- **Local Inno Setup compilation:** `ISCC.exe` is not installed on the local development host; `.github/workflows/release.yml` compiles and verifies `Offload-Setup-0.1.0-x64.exe` on `windows-latest`.
- **Code signing:** Release binaries and installer are unsigned in `0.1.0`; users verify integrity via `SHA256SUMS.txt`.
- **GUI icon resource:** `offload-gui.exe` itself does not embed an `.rc` icon resource (no build-script crate added); the Inno Setup installer installs `offload.ico` alongside the binaries and binds it to Start Menu, Desktop, and Apps & Features entries.
