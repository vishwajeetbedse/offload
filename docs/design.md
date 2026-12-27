# Offload — Milestone 1 Design

Short, grounded design for the current read-only prototype. Earlier verbose Milestone 0 specs are preserved in [docs/archive/](archive/).

## Goal (Milestone 1)

A small, zero-runtime-dependency Python 3.12+ CLI that inspects Windows drives and folders **strictly read-only**:

- `python -m offload drives [--json]` — list every accessible drive with total, used, free bytes, and filesystem type.
- `python -m offload scan <path> [--top N] [--no-hardlinks] [--json]` — scan a path read-only, classify items with the 5 risk labels, report edge cases and access errors, and list the N largest folders (default: 20).

## Out of Scope Right Now

Moving, deleting, recipe DSL, Ollama, FTS5/RAG, desktop GUI, and installer. None of those get designed in detail until this core works cleanly on real drives.

## Module Layout

- `src/offload/drives.py` — enumerates Windows logical drives via `GetLogicalDrives` / `GetDriveTypeW` / `GetVolumeInformationW` (`ctypes`) and `shutil.disk_usage`. Unready or inaccessible drives are recorded with an error instead of crashing.
- `src/offload/scanner.py` — iterative (non-recursive) `os.scandir` walker with strict read-only semantics (never opens file contents):
  - **Long paths:** normalizes local paths to `\\?\` (and UNC paths to `\\?\UNC\`) before Windows API calls; strips the prefix for display and rule matching.
  - **Junctions & symlinks:** inspects `st_file_attributes` (`FILE_ATTRIBUTE_REPARSE_POINT`) and `st_reparse_tag` (`IO_REPARSE_TAG_MOUNT_POINT` for junctions, `IO_REPARSE_TAG_SYMLINK` for symlinks). Never follows directory links, preventing infinite loops and double-counting.
  - **Cloud placeholders:** recognizes Cloud Files API reparse tags (`IO_REPARSE_TAG_CLOUD*`, `0x9000x01A`) separately from junctions/symlinks so OneDrive folders are not skipped as `other_reparse_count`, and checks `FILE_ATTRIBUTE_OFFLINE`, `FILE_ATTRIBUTE_RECALL_ON_OPEN`, and `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` from directory metadata only. Never opens the file or calls `os.lstat` on cloud reparse files, so stubs are never downloaded. Tracks placeholder counts and logical bytes separately from local-on-disk bytes.
  - **Hard links:** `os.scandir`'s cached `WIN32_FIND_DATA` on Windows reports `st_nlink == 0` / `st_ino == 0`. `scanner.py` calls `os.lstat` (metadata only — no content read) by default (`check_hardlinks=True`, disable with `--no-hardlinks`) to track `(st_dev, st_ino)` for files with `st_nlink > 1`, counting unique bytes once while keeping logical bytes separate.
  - **Access errors:** catches `OSError` / `PermissionError`, records structured errors (`path`, `errno`, `message`), marks the scan incomplete (`error_count > 0`), and continues scanning.
  - **Top folders:** accumulates inclusive byte totals along the directory stack in reverse discovery order (`O(dirs)`). When hard-link dedup is enabled, `seen_hardlinks` adds memory proportional to unique files with `st_nlink > 1`, and whichever folder is visited first receives the unique bytes for a shared hard link (the total `ScanResult.unique_bytes` is unaffected).
- `src/offload/rules.py` — small, ordered, deterministic rule list producing one of the 5 exact labels:
  - `usually safe to remove`
  - `safe with a catch`
  - `remove by the official method`
  - `do not touch`
  - `unknown` (default when nothing matches)
  Canonicalizes paths (stripping `\\?\`, lowercasing on Windows, normalizing separators) and always blocks direct action on `Windows`, `Program Files`, `Program Files (x86)`, and `ProgramW6432`.
- `src/offload/cli.py` — `argparse`-based CLI with `--json` output and terminal control-char/ANSI sanitization for untrusted filenames and paths.

## Known Real-World Limits (Not Hand-Waved)

- **Used space vs. Windows Explorer / Properties:** Windows drive "used space" includes NTFS metadata (`$MFT`, `$LogFile`, bitmap), System Volume Information (shadow copies / restore points), pagefile/hiberfil permissions, sparse/compressed file allocation vs logical sizes, hard-link sharing, cluster slack/allocation rounding, and directories inaccessible to a non-admin user. A read-only user-space `os.scandir` total will normally be **lower** than the volume's `used` figure from `shutil.disk_usage` / Windows.
- **Measured scan timings (maintainer machine, initial M1 run with hard-link checking on):**
  - `C:\`: 1,410,051 files / 259,424 folders in **177.42 s** (186.24 GiB unique, 203.28 GiB logical, 17.03 GiB deduped across 46,653 hard-link duplicates, 199 access errors) vs 243.26 GiB reported used.
  - `D:\`: 184,578 files / 11,806 folders in **9.45 s** (183.94 GiB unique, 2 access errors) vs 188.25 GiB reported used.
  - `E:\`: 115,010 files / 14,441 folders in **14.50 s** (53.81 GiB unique, 2 junctions skipped, 2 access errors) vs 54.31 GiB reported used.
- **Cross-folder hard-link attribution:** total `unique_bytes` is exact, while per-folder `unique_bytes` credits the first-visited folder in `os.scandir` order.
- **Cloud placeholders:** file-attribute flags and Cloud Filter reparse tags prevent content reads/hydration during scan, but tests against mocked `stat_result` only verify our branch logic — live OneDrive testing has not been done yet.
- **Symlinks without Developer Mode / admin:** Windows returns `WinError 1314` unless Developer Mode or elevation is active.
