# Offload — Milestone 1 Design

Short, grounded design for the current read-only prototype. Earlier verbose Milestone 0 specs are preserved in [docs/archive/](archive/).

## Goal (Milestone 1)

A small, zero-runtime-dependency Python 3.12+ CLI that inspects Windows drives and folders **strictly read-only**:

- `python -m offload drives [--json]` — list every accessible drive with total, used, free bytes, and filesystem type.
- `python -m offload scan <path> [--top N] [--json]` — scan a path read-only, classify items with the 5 risk labels, report edge cases and access errors, and list the N largest folders (default: 20).

## Out of Scope Right Now

Moving, deleting, recipe DSL, Ollama, FTS5/RAG, desktop GUI, and installer. None of those get designed in detail until this core works cleanly on real drives.

## Module Layout

- `src/offload/drives.py` — enumerates Windows logical drives via `GetLogicalDrives` / `GetDriveTypeW` / `GetVolumeInformationW` (`ctypes`) and `shutil.disk_usage`. Unready or inaccessible drives are recorded with an error instead of crashing.
- `src/offload/scanner.py` — iterative (non-recursive) `os.scandir` walker with strict read-only semantics (never opens file contents):
  - **Long paths:** normalizes local paths to `\\?\` (and UNC paths to `\\?\UNC\`) before Windows API calls; strips the prefix for display and rule matching.
  - **Junctions & symlinks:** inspects `st_file_attributes` (`FILE_ATTRIBUTE_REPARSE_POINT`) and `st_reparse_tag` (`IO_REPARSE_TAG_MOUNT_POINT` for junctions, `IO_REPARSE_TAG_SYMLINK` for symlinks). Never follows directory links, preventing infinite loops and double-counting.
  - **Cloud placeholders:** checks `FILE_ATTRIBUTE_OFFLINE`, `FILE_ATTRIBUTE_RECALL_ON_OPEN`, and `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` from directory metadata only. Never opens the file, so OneDrive Files On-Demand stubs are never downloaded. Tracks placeholder counts and logical bytes separately from local-on-disk bytes.
  - **Hard links:** `os.scandir`'s cached `WIN32_FIND_DATA` on Windows reports `st_nlink == 0` / `st_ino == 0`. `scanner.py` calls `os.lstat` (metadata only — no content read) by default (`check_hardlinks=True`, disable with `--no-hardlinks`) to track `(st_dev, st_ino)` for files with `st_nlink > 1`, counting unique bytes once while keeping logical bytes separate. On huge drives we measure the actual wall-clock cost rather than guessing.
  - **Access errors:** catches `OSError` / `PermissionError`, records structured errors (`path`, `errno`, `message`), marks the scan incomplete (`error_count > 0`), and continues scanning.
  - **Top folders:** accumulates inclusive byte totals along the directory stack during the walk so memory stays proportional to directory depth/count rather than file count.
- `src/offload/rules.py` — small, ordered, deterministic rule list producing one of the 5 exact labels:
  - `usually safe to remove`
  - `safe with a catch`
  - `remove by the official method`
  - `do not touch`
  - `unknown` (default when nothing matches)
  Canonicalizes paths (stripping `\\?\`, lowercasing on Windows, normalizing separators) and always blocks direct action on `Windows`, `Program Files`, `Program Files (x86)`, and `ProgramW6432`.
- `src/offload/cli.py` — `argparse`-based CLI with `--json` output and terminal control-char/ANSI sanitization for untrusted filenames and paths.

## Known Real-World Limits (Not Hand-Waved)

- **Used space vs. Windows Explorer / Properties:** Windows drive "used space" includes NTFS metadata (`$MFT`, `$LogFile`, bitmap), System Volume Information (shadow copies / restore points), pagefile/hiberfil permissions, hard-link sharing, cluster slack/allocation rounding, and directories inaccessible to a non-admin user. A read-only user-space `os.scandir` total will normally be **lower** than the volume's `used` figure from `shutil.disk_usage` / Windows.
- **Hard-link detection cost:** calling `os.lstat` on every file adds one syscall per file on Windows. We measure it directly on real drives rather than guessing.
- **Cloud placeholders:** file-attribute flags prevent content reads/hydration during scan, but tests against mocked `stat_result` only verify our branch logic — live OneDrive testing has not been done yet.
- **Symlinks without Developer Mode / admin:** Windows returns `WinError 1314` unless Developer Mode or elevation is active; junction tests require non-sandbox permissions to create NTFS reparse points.
