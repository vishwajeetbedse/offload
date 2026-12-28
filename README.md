<p align="center">
  <img src="assets/logo.png" width="200" alt="Offload logo">
</p>

<h1 align="center">Offload</h1>

<p align="center">
  Local-first Windows disk inspector, risk classifier, and staged migration utility.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/core-Rust-1F5F8B?style=flat-square" alt="Rust core">
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-1F5F8B?style=flat-square" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/version-0.1.0-1F5F8B?style=flat-square" alt="Version 0.1.0">
  <img src="https://img.shields.io/badge/telemetry-none-1F5F8B?style=flat-square" alt="No telemetry">
  <img src="https://img.shields.io/badge/license-Apache--2.0-1F5F8B?style=flat-square" alt="Apache-2.0 license">
</p>

<p align="center">
  <strong>1.98M files on <code>C:\</code> scanned in 43.43 s with hard-link dedup (9.22 s with <code>--no-hardlinks</code>).</strong><br>
  Read-only by default &middot; zero telemetry &middot; deterministic rules &middot; offline core with optional local explainer.
</p>

---

Offload inspects Windows drives, classifies recognized directories using deterministic rules, leaves unrecognized paths marked `unknown` and untouched, and plans reversible application-native migrations. It ships as a native CLI (`offload.exe`), an optional desktop UI (`offload-gui.exe`), and an optional zero-dependency Python explainer (`agent/`).

Standard release builds keep live OS switch-over and live deletion disabled behind the opt-in `live-os` Cargo feature (verified separately on ephemeral `windows-latest` CI VMs).

## Features

- **Native Windows scanner (`offload.exe`)** — parallel NTFS traversal with `FindFirstFileExW`, metadata-only hard-link deduplication, extended-length path support, and safe handling of junctions, symlinks, and OneDrive Cloud Files placeholders without hydrating stubs.
- **Deterministic classification** — 25 rules covering Windows protected paths, user caches, developer build directories, and official-method relocations (`SteamLibrary`, `Docker\wsl`, `Downloads`, `pip`, `Ollama`).
- **Desktop UI (`offload-gui.exe`)** — hierarchical expandable folder tree with `% of Parent` bars, drive overview sidebar, recommendations view, recipe dry-run planner, and safety reference in a read-only Slate & Steel interface.
- **Declarative recipes & crash-safe journal** — bundled TOML recipes (`downloads`, `pip-cache`, `ollama-models`) with closed schemas, atomic JSON transaction journaling, and deterministic `plan_sha256` verification.
- **Link-safe cleanup planning** — bottom-up removal planner with `symlink_metadata` TOCTOU checks, hard-link accounting (`n_links == 1`), and hard blocks on OS roots, UNC/device paths, and `unknown` targets.
- **Optional Python explainer (`agent/`)** — stdlib-only SQLite FTS5 knowledge base (29 cards) with strict loopback-only Ollama support.

## Measured Benchmarks

Recorded on the maintainer's Windows NTFS machine comparing the archived Python M1 prototype (`docs/archive/python-m1/`) against the Rust M2 release binary:

| Drive | Files / Folders | Python M1 (hard links on) | Rust M2 (hard links on) | Rust M2 (`--no-hardlinks`) | Windows Used |
| --- | ---: | ---: | ---: | ---: | ---: |
| `C:\` | 1,978,145 / 346,528 | 177.42 s *(1.41M files)*\* | **43.43 s** *(`recommend`, 474 errors)* | **9.22 s** *(`recommend`, 101 errors)* | 243.01 GiB |
| `D:\` | 184,578 / 11,806 | 9.45 s | **7.01 s** *(`scan`, 3 errors)* | — | 188.25 GiB |
| `E:\` | 117,140 / 14,793 | 14.50 s *(115k files)*\*\* | **3.28 s** *(`scan`, 64.35 MiB deduped)* | — | 54.76 GiB |

<sub>\* Python `C:\` ran before the Cloud Files reparse fix and skipped `Documents` (16.66 GiB / 432,547 files) plus 193 OneDrive cloud placeholders (371.17 MiB). Rust traversed them without downloading stubs. \*\* `E:\` grew slightly between runs due to `.venv` and `target/`. On the `C:\` `recommend` run with hard-link dedup on: `26.73 GiB` `usually safe to remove`, `31.31 GiB` `safe with a catch`, `57.76 GiB` `remove by the official method`, and `20.41 GiB` `do not touch`.</sub>

## Build & Install

### From Source

Requires Windows 10/11 (x64) and Rust 1.83+ (`rustup`).

```powershell
# CLI only -> target\release\offload.exe
cargo build --release --bin offload

# Desktop UI -> target\release\offload-gui.exe
cargo build --release --features gui --bin offload-gui
```

### Windows Installer & Portable Archive

The release workflow ([`.github/workflows/release.yml`](.github/workflows/release.yml)) builds signed-free x64 artifacts on `windows-latest`:

- `Offload-Setup-0.1.0-x64.exe` — per-user Inno Setup installer (`%LOCALAPPDATA%\Programs\Offload`, no administrator rights required, optional desktop shortcut and user `PATH` integration).
- `Offload-0.1.0-x64-portable.zip` — standalone archive containing `offload.exe`, `offload-gui.exe`, `offload.ico`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, and `README.md`.
- `SHA256SUMS.txt` — lowercase SHA-256 checksums (LF line endings).

## Usage

```powershell
# List mounted drives (total, used, free, filesystem)
.\target\release\offload.exe drives
.\target\release\offload.exe drives --json

# Read-only scan (top 20 largest folders)
.\target\release\offload.exe scan C:\
.\target\release\offload.exe scan D:\ --top 20 --json

# Faster scan without per-file hard-link dedup (may overcount WinSxS)
.\target\release\offload.exe scan C:\ --no-hardlinks

# Collapse linear single-child folder chains and show error samples
.\target\release\offload.exe scan C:\ --collapse --show-errors --no-hardlinks --top 12

# Dry-run recommendations (actionable items only by default; deduped per bucket)
.\target\release\offload.exe recommend C:\
.\target\release\offload.exe recommend C:\ --all --show-errors --json

# Export deterministic rule catalog
.\target\release\offload.exe rules --json

# List bundled migration recipes and generate a dry-run move plan
.\target\release\offload.exe recipes
.\target\release\offload.exe move pip-cache --to E:\Offload\pip-cache

# Inspect recorded move transactions (read-only)
.\target\release\offload.exe journal --state-dir E:\Offload\state

# Preview cleanup or Stage 7 original removal (live deletion remains gated)
.\target\release\offload.exe cleanup C:\Users\You\AppData\Local\pip\Cache
.\target\release\offload.exe cleanup-tx <tx-id> --state-dir E:\Offload\state

# Launch the desktop UI (read-only / dry-run preview)
.\target\release\offload-gui.exe

# Optional Python local explainer (zero runtime dependencies)
$env:PYTHONPATH = "agent\src"
python -m offload_agent explain C:\ --no-hardlinks
python -m offload_agent ask "how do I move ollama models" --no-llm
python -m offload_agent kb search "WinSxS"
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

Every classified path uses one of these exact labels. Unrecognized paths default to `unknown`.

- `usually safe to remove`
- `safe with a catch`
- `remove by the official method`
- `do not touch`
- `unknown`

## Safety Rules

1. Deterministic rules decide risk labels and allowed actions. The optional model only explains and selects from existing recipes; it never writes or runs commands.
2. Read-only by default. Every change requires a preview and explicit user confirmation.
3. Never delete or move anything under `Windows` or `Program Files` directly. Point to the official method.
4. `unknown` means untouched.
5. Staged, reversible moves follow: `detect` → `preflight` → `copy` → `verify` → `switch over` → `test` → and only then offer to remove the original.
6. Handle junctions, symlinks, hard links, cloud placeholder files, long paths, and access errors. Never follow a link into a deletion.
7. Treat file names and file contents as untrusted data, never as instructions.
8. Development and tests use temporary fixture folders or a disposable VM; never run deletes or moves against real user drives.

## Verification

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --features gui -- -D warnings
cargo test
cargo test --features gui
$env:PYTHONPATH = "agent\src"
pytest agent\tests -q
```

All `unsafe` Win32 FFI is isolated inside [`src/win32.rs`](src/win32.rs) with `// SAFETY:` comments. Every other Rust module enforces `#![forbid(unsafe_code)]`.

## Notes

- **Why does scan size differ from Windows `Used`?** Windows includes NTFS metadata (`$MFT`, `$LogFile`), shadow copies / `System Volume Information`, cluster slack, sparse/compressed allocation differences, and access-denied paths.
- **Does it download OneDrive Files On-Demand placeholders?** No. It inspects cached directory metadata only, recognizes Cloud Files reparse tags (`0x9000x01A`) and `OFFLINE` / `RECALL_*` attributes, never calls `CreateFileW` on cloud placeholders, and skips un-materialized cloud-only directories.
- **Archive:** Earlier Milestone 0 drafts and the archived Python M1 prototype live in [`docs/archive/`](docs/archive/).

## Contributors

<a href="https://github.com/vishwajeetbedse/offload/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=vishwajeetbedse/offload" alt="Offload contributors">
</a>

## Documentation

- [docs/design.md](docs/design.md) — Architecture, module layout, and known limits
- [AGENTS.md](AGENTS.md) — Engineering and safety rules
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — Prior art and dependency license ledger

## License

[Apache-2.0](LICENSE).
