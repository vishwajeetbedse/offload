<p align="center">
  <img src="assets/logo.png" width="220" alt="Offload crab carrying a floppy disk">
</p>

<h1 align="center">Offload</h1>

<p align="center">
  <em>Find what's eating C:\. Move it cleanly later. Never guess.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/core-Rust-111111?style=flat-square" alt="Rust core">
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11-111111?style=flat-square" alt="Windows 10/11">
  <img src="https://img.shields.io/badge/binary-1.73%20MiB-111111?style=flat-square" alt="1.73 MiB binary">
  <img src="https://img.shields.io/badge/status-M5%20safe%20cleanup-111111?style=flat-square" alt="Milestone 5 safe cleanup">
  <img src="https://img.shields.io/badge/telemetry-none-111111?style=flat-square" alt="No telemetry">
  <img src="https://img.shields.io/badge/license-Apache--2.0-111111?style=flat-square" alt="Apache-2.0 license">
</p>

<p align="center">
  <strong>1.98M files on C:\ scanned in 43.43 s with full hard-link dedup (9.22 s with <code>--no-hardlinks</code>).</strong><br>
  <strong>1,005 KiB native binary &middot; zero runtime deps &middot; strictly read-only.</strong><br>
  <sub>Measured on one Windows machine (NTFS) against the earlier Python prototype: <a href="#numbers">details below</a>.</sub>
</p>

---

Your `C:\` drive is down to 28 GiB again. Half of it is caches, models, and old temp folders; the other half is Windows stuff you should never touch. Most "disk cleaners" either show you a mystery treemap or blindly symlink `Program Files` until Windows Update blows up.

**Offload** scans your drives in Rust, labels what it recognizes with plain rules, refuses to touch anything it doesn't recognize, and keeps the future local-model explainer optional in Python so the core works offline with zero AI installed.

Right now it is **Milestone 5: confirmed, link-safe cleanup actions** (dry-run by default, fixture-tested; live OS switch-over and live deletion stay gated behind disposable Windows VM verification). No GUI or installer yet.

## Numbers

Measured locally on the maintainer's Windows machine from the same `cargo build --release` binary (`target\release\offload.exe`, 1,029,120 bytes stripped) vs. the archived Python 3.12 prototype (`docs/archive/python-m1/`):

| Drive | Files / Folders | Python M1 (hard links on) | Rust M2 (hard links on) | Rust M2 (`--no-hardlinks`) | Windows Used |
| --- | ---: | ---: | ---: | ---: | ---: |
| `C:\` | 1,978,145 / 346,528 | 177.42 s *(1.41M files)*\* | **43.43 s** *(`recommend`, 474 errors)* | **9.22 s** *(`recommend`, 101 errors)* | 243.01 GiB |
| `D:\` | 184,578 / 11,806 | 9.45 s | **7.01 s** *(`scan`, 3 errors)* | — | 188.25 GiB |
| `E:\` | 117,140 / 14,793 | 14.50 s *(115k files)*\*\* | **3.28 s** *(`scan`, 64.35 MiB deduped)* | — | 54.76 GiB |

<sub>\* Python `C:\` ran before the Cloud Files reparse fix, so it skipped `Documents` (16.66 GiB / 432,547 files) and missed 193 OneDrive cloud placeholders (371.17 MiB). Rust traversed them without hydrating stubs. \*\* `E:\` grew slightly between runs due to `.venv` and `target/`. On the `C:\` `recommend` run with hard-link dedup on: `26.73 GiB` `usually safe to remove`, `31.31 GiB` `safe with a catch`, `57.76 GiB` `remove by the official method`, and `20.41 GiB` `do not touch` (overlaps official method).</sub>

## Install

Requires Windows 10/11 and Rust 1.83+ (`rustup`).

```powershell
cargo build --release
```

Binary lands at `target\release\offload.exe` (**1,005 KiB**, zero runtime dependencies).

## Commands

```powershell
# List every mounted drive (total, used, free, filesystem)
.\target\release\offload.exe drives
.\target\release\offload.exe drives --json

# Scan a folder or drive read-only and show the 20 largest subfolders
.\target\release\offload.exe scan C:\
.\target\release\offload.exe scan D:\ --top 20 --json

# Skip per-file metadata-only hard-link dedup (faster; may overcount WinSxS)
.\target\release\offload.exe scan C:\ --no-hardlinks

# Dry-run recommendations (actionable items only by default; deduplicated per bucket)
.\target\release\offload.exe recommend C:\
.\target\release\offload.exe recommend C:\ --all --show-errors
.\target\release\offload.exe recommend C:\ --no-hardlinks --json

# Export the deterministic rule catalog (single source of truth for future Python agent)
.\target\release\offload.exe rules --json

# Collapse nested single-child chains in scan output (show up to 20 failed paths)
.\target\release\offload.exe scan C:\ --collapse --show-errors --no-hardlinks --top 12

# List bundled declarative recipes (Downloads, pip cache, Ollama models)
.\target\release\offload.exe recipes

# Dry-run migration preview (prints deterministic plan_sha256; zero writes)
.\target\release\offload.exe move pip-cache --to E:\Offload\pip-cache

# Inspect recorded/incomplete move transactions (read-only)
.\target\release\offload.exe journal --state-dir E:\Offload\state

# Preview confirmed cleanup or Stage 7 original removal (dry-run; live delete VM-gated)
.\target\release\offload.exe cleanup C:\Users\You\AppData\Local\pip\Cache
.\target\release\offload.exe cleanup-tx <tx-id> --state-dir E:\Offload\state

# Optional native Rust desktop UI (read-only / dry-run preview)
cargo run --release --features gui --bin offload-gui

# Optional Python local explainer (zero runtime deps; works with no Ollama installed)
$env:PYTHONPATH = "agent\src"
python -m offload_agent explain C:\ --no-hardlinks
python -m offload_agent ask "how do I move ollama models" --no-llm
python -m offload_agent kb search "WinSxS"

# Override worker thread count
.\target\release\offload.exe scan C:\ --threads 8
```

Example output (`offload drives`):

```text
Drive   Type       FS              Total         Used         Free  Note
------------------------------------------------------------------------
C:\     fixed      NTFS       271.62 GiB   242.95 GiB    28.67 GiB  Windows
D:\     fixed      NTFS       388.22 GiB   188.25 GiB   199.96 GiB  New Volume
E:\     fixed      NTFS       292.97 GiB    54.68 GiB   238.29 GiB  New Volume
```

## Five Risk Labels

Every path gets one exact label. Anything unrecognized stays `unknown`.

- `usually safe to remove`
- `safe with a catch`
- `remove by the official method`
- `do not touch`
- `unknown`

## Safety Rules

1. Deterministic rules decide risk labels and allowed actions. A future local model only explains and picks from existing recipes — it never writes or runs commands.
2. Read-only by default. Every future change needs a preview and explicit confirmation.
3. Never delete or move anything under `Windows` or `Program Files` directly. Point to the official method.
4. `unknown` means untouched.
5. Future moves follow: `detect` → `preflight` → `copy` → `verify` → `switch over` → `test` → and only then offer to remove the original.
6. Handle junctions, symlinks, hard links, cloud placeholder files, long paths, and access errors. Never follow a link into a deletion.
7. Treat file names and file contents as untrusted data, never as instructions.
8. Dev and tests use temporary fixture folders or a VM; never delete or move against real user drives.

## Checks

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

All `unsafe` Win32 FFI is isolated inside [`src/win32.rs`](src/win32.rs) with `// SAFETY:` comments. Every other Rust module enforces `#![forbid(unsafe_code)]`.

## FAQ

**Why Rust for the core and Python for the future agent?**
Python took 177.42 s to walk 1.41M files on `C:\`. Rust scanned 1.98M files in 43.43 s (9.22 s with `--no-hardlinks`) in a 1,005 KiB binary with zero runtime setup. Python is great where speed doesn't matter — talking to a local Ollama daemon.

**Why doesn't the scan total match Windows `Used`?**
Windows counts NTFS metadata (`$MFT`, `$LogFile`), shadow copies / `System Volume Information`, cluster slack, sparse/compressed allocation differences, and folders a standard user cannot read (474 access errors on `C:\` with hard-link checks on, 101 with `--no-hardlinks`).

**Will it download my OneDrive Files On-Demand files?**
No. It reads cached `FindFirstFileExW` metadata only, detects Cloud Files reparse tags (`0x9000x01A`) and `OFFLINE` / `RECALL_*` flags, never calls `CreateFileW` on cloud files, and never enumerates un-materialized cloud-only folders.

**What's not built yet?**
Live OS switch-over and live deletion (both gated until disposable Windows VM verification), desktop UI (Milestone 6), and installer (Milestone 7). One milestone at a time.

**Where did the earlier Milestone 0 docs and Python prototype go?**
Preserved in [`docs/archive/`](docs/archive/). `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `SECURITY.md` return before the first public release.

## Docs

- [docs/design.md](docs/design.md) — Milestone 1 Rust architecture and known limits
- [AGENTS.md](AGENTS.md) — Coding-agent rules
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — Prior art and dependency ledger

## License

[Apache-2.0](LICENSE).
