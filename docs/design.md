# Offload — Design (Rust Core + Optional Python Agent, Milestone 5)

Short, grounded design for the current read-only CLI. Earlier Milestone 0 specs and the Python M1 baseline live in [docs/archive/](archive/).

## Architecture Split

- **Core engine (Rust, repo root):** fast, safe, native Windows scanning, drive reporting, deterministic classification, dry-run recommendations, and future verified moves. Ships as a single stripped `.exe` (**1,005 KiB** in release build, 1,029,120 bytes).
- **Optional local agent / explainer (`agent/`, Python 3.12+ stdlib only):** reads `offload rules --json` and `offload recommend --json` via `shell=False`, indexes 29 static plain-language KB cards (all 25 Rust rule IDs + 4 concepts) in in-memory SQLite FTS5, and optionally connects to Ollama strictly over loopback (`127.0.0.1`/`::1`, pinned resolved `localhost` IP, no proxies, no redirects, 256 KiB response cap, Unicode `Cc`/`Cf`/`Zl`/`Zp` + `<UNTRUSTED_DATA>` stripping, double allow-list validation). Works identically when Ollama is stopped or absent.

## Milestone 4 Scope

Adds declarative migration recipes, crash-safe atomic JSON journaling, and the 7-stage reversible move engine (`detect -> preflight -> copy (staging) -> verify -> switch over -> test -> offer cleanup`):
- Bundled TOML recipes (`recipes/downloads.toml`, `recipes/pip-cache.toml`, `recipes/ollama-models.toml`) embedded via `include_str!` with closed `#[serde(deny_unknown_fields)]` schemas and zero shell execution.
- `src/journal.rs` (`#![forbid(unsafe_code)]`) — atomic `.tmp` + `sync_all()` + `rename` JSON journal (`open_readonly()` for read-only CLI inspection).
- `src/migrator.rs` (`#![forbid(unsafe_code)]`) — `PlatformAdapter` trait, deterministic `plan_sha256` (excluding ephemeral `tx_id`/`staging_dir`), dual-tree SHA-256 verification before switch-over, rollback error reporting (`RolledBack` vs `Failed`), ancestor reparse checks, extended-length path handling, and `logical_bytes` preflight sizing.
- **Safety gate:** `PreviewSystemAdapter` fails closed before copying (`supports_live_switch_over() == false`) until live `HKCU\Environment` and `SHSetKnownFolderPath` adapters are validated in a disposable Windows VM. Stage 7 original removal is never performed in M4 (`AwaitingCleanupDecision`).
- Note on `downloads.toml`: uses `"remove by the official method"` for the Known Folder API move recipe, while `rules.rs` labels `C:\Users\<user>\Downloads` `"safe with a catch"` during scanning (user files you often want to keep).
## Milestone 5 Scope

Adds confirmed, link-safe cleanup actions (`src/cleanup.rs`, `#![forbid(unsafe_code)]`, zero `remove_dir_all`) and `TxStage::CleanedUp` in `src/journal.rs`:
- Hard-blocks OS/system/Program Files/drive/bare-user roots across all drive letters, UNC & device-namespace paths (`\\?\unc\`, `\\.\`, `\\?\globalroot\`, `\\?\volume{`), `progra~`/`window~` 8.3 segments, and `unknown`/`do not touch`/`remove by the official method` standalone paths.
- Never follows junctions, symlinks, or cloud placeholders; bottom-up `fs::symlink_metadata` rechecks immediately before each `fs::remove_file`/`fs::remove_dir` abort cleanly on NTFS junction TOCTOU swaps.
- Hard-link safe: counts only `n_links == 1` files toward `reclaimable_bytes` / `estimated_freed_bytes` via `win32::file_link_info`.
- Stage 7 (`build_tx_cleanup_plan` / `cleanup-tx`): requires `TxStage::AwaitingCleanupDecision` and intact non-linked `target_dir` before allowing removal of `source_dir`, then marks `TxStage::CleanedUp`.
- **Safety gate:** CLI `--execute` hardcodes `CleanupPolicy::LiveGated` (fails closed before opening journal for writes or deleting anything) until disposable Windows VM verification.
- Out of scope right now: live OS switch-over/deletion, GUI (M6), installer (M7).

## Module Layout

- `src/win32.rs` — **sole module allowed to use `unsafe`**. Wraps:
  - `GetLogicalDrives`, `GetDriveTypeW`, `GetVolumeInformationW`, `GetDiskFreeSpaceExW` (with RAII `SetThreadErrorMode` to suppress unready-drive dialogs)
  - `FindFirstFileExW` (`FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH` — skips 8.3 short names, batches NTFS reads) + `FindNextFileW`
  - `CreateFileW` (`FILE_READ_ATTRIBUTES` only, `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`) + `GetFileInformationByHandle` for metadata-only link counts/file IDs and root existence checks
  - Never opens file streams, never follows descendant links, never writes/moves/deletes.
- `src/drives.rs` (`#![forbid(unsafe_code)]`) — typed `DriveInfo`, `list_drives()`, binary-unit `format_bytes()`.
- `src/recommend.rs` (`#![forbid(unsafe_code)]`) — dry-run recommendation engine (`dry_run: true` hardcoded): picks best target drive (fixed NTFS, different letter from scan root, most free bytes), deduplicates overlapping ancestors per bucket (`Cleanable | Movable`, `OfficialMethod`, `Protected`), and provides `collapse_single_child_chains()` for `scan --collapse`.
- `src/rules.rs` (`#![forbid(unsafe_code)]`) — deterministic rules with the 5 exact labels (`unknown` default), `ActionKind`, `method`, precomputed `Classifier::from_env()`, full Windows path normalization (`\\?\`, `\\?\UNC\`, `.`/`..`), unconditional protection of `Windows`/`Program Files`, user-profile scoping (`\Users\<user>\...`) for caches/models/`Downloads`/Chrome-Edge-Firefox profile caches/Spotify offline cache, drive-root scoping for `$Recycle.Bin`, and official-method rules for `SteamLibrary` and `Docker\wsl`.
- `src/scanner.rs` (`#![forbid(unsafe_code)]`) — parallel `rayon::scope` directory traversal:
  - `child_id > parent_id` invariant (parent allocates its `DirNode` before spawning children), giving exact `O(dirs)` reverse-order rollup.
  - Junctions (`IO_REPARSE_TAG_MOUNT_POINT`), symlinks (`IO_REPARSE_TAG_SYMLINK`), and unknown reparse tags are skipped and counted without looping.
  - Cloud Files reparse tags (`0x9000x01A`) are distinguished from links; cloud-only placeholder files (`OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS`) never call `CreateFileW`, and un-materialized cloud-only directories are not enumerated.
  - Hard-link dedup (`n_links > 1 && file_id != 0`) collects candidates and deduplicates deterministically sorted by `(path, volume_serial, file_id)` using `FxHashSet`.
  - Preserves exact invariants: `unique_bytes == local_bytes + cloud_placeholder_bytes` and `logical_bytes == unique_bytes + hardlink_saved_bytes`.
- `src/cli.rs` (`#![forbid(unsafe_code)]`) — `clap` CLI, `--json` output, and `sanitize_text()` escaping C0/C1/DEL, bidi, ALM, and zero-width characters in untrusted names/paths.

## Measured Results (Maintainer Machine)

- Binary size: `target\release\offload.exe` = **1,029,120 bytes (1,005 KiB)** stripped.
- `C:\` `recommend` (1,978,145 files / 346,528 folders, hard-link dedup on): **43.43 s** (`26.73 GiB` usually safe, `31.31 GiB` safe with a catch, `57.76 GiB` official method, `20.41 GiB` do not touch, 474 access errors). With `--no-hardlinks`: **9.22 s** (101 access errors). Python M1 baseline (pre-cloud-fix, 1,410,051 files): **177.42 s**.
- `D:\` `scan` (184,578 files / 11,806 folders, hard-link dedup on): **7.01 s** (3 access errors; Python M1: **9.45 s**).
- `E:\` `scan` (117,140 files / 14,793 folders, hard-link dedup on): **3.28 s** (260 dupes / 64.35 MiB deduped, 3 access errors; Python M1 on 115,010 files: **14.50 s**).

## Known Real-World Limits

- **Gap vs Windows `Used`:** NTFS metadata, shadow copies, sparse/compressed allocation differences, cluster slack, and access-denied entries account for the difference between `scan` unique bytes and volume `used`.
- **ReFS 128-bit file IDs:** `BY_HANDLE_FILE_INFORMATION` returns 64-bit file IDs (exact on NTFS; could collide on huge ReFS volumes). Switch to `GetFileInformationByHandleEx(FileIdInfo)` if ReFS support is added later.
- **Secondary OS installs:** `rules.rs` resolves `Windows` / `Program Files` from the running OS environment; secondary Windows installs on `D:\` are currently `unknown`.
- **Live cloud & symlink tests:** Cloud placeholder handling was tested via pure helper unit tests (not a live OneDrive test fixture), and symlink creation skipped with `os error 1314` (Developer Mode / admin required).
- **Top-20 nesting:** Largest subfolders include parent/child chains (`C:\Users`, `C:\Users\...`, `...\AppData`).
- **CI license check:** `.github/workflows/ci.yml` currently runs `fmt`, `clippy`, and `test`; add `cargo-deny` / license check before public release.
