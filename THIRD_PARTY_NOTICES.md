# Third-Party Notices and Prior Art

Offload is an original open-source project licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).

## Policy

1. **Apache-2.0 compatibility:** All bundled or runtime third-party code dependencies must use licenses compatible with Apache-2.0.
2. **No incompatible copyleft code:** GPL-licensed or otherwise incompatible code must **never** be copied, translated, or adapted into this repository.
3. **Mandatory tracking:** Every third-party runtime, build, or documentation dependency must be recorded in this file with its name, version, license, and upstream source.

## Studied Prior Art (No Code Copied)

The following existing tools were reviewed strictly for public behavior, user-experience patterns, and problem-space understanding. **Zero code, scripts, assets, or text was copied or adapted from any of them.**

| Project | Known License | How Referenced | Code Copied? |
| --- | --- | --- | --- |
| `imDema/FreeMove` | GPL-3.0 | Public behavior and concepts only (incompatible with Apache-2.0) | **No** |
| `BytexGrid/NeatShift` | GPL-3.0 | Public behavior and concepts only (incompatible with Apache-2.0) | **No** |
| WizTree | Freeware / Proprietary | Disk-analysis UX concepts only | **No** |
| TreeSize Free | Freeware / Proprietary | Hierarchical folder tree layout concepts only (original palette, code, and assets) | **No** |
| WinDirStat | GPL | Disk-analysis UX concepts only | **No** |
| BleachBit | GPL | Cleanup UX concepts only | **No** |

## Current Direct Dependencies — Rust Core

Default build checks **63** locked Windows crates (direct and transitive) and the `--features gui` build checks **220** locked Windows crates via `cargo metadata`; zero crates carry GPL/LGPL/AGPL or missing licenses.

| Crate | Locked Version | License | Source | Purpose | Bundled in Binary? |
| --- | --- | --- | --- | --- | --- |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | https://crates.io/crates/clap | CLI argument parsing | Yes |
| `rayon` | 1.12.0 | MIT OR Apache-2.0 | https://crates.io/crates/rayon | Parallel directory traversal | Yes |
| `rustc-hash` | 2.1.5 | Apache-2.0 OR MIT | https://crates.io/crates/rustc-hash | Fast integer set for hard-link dedup | Yes |
| `serde` | 1.0.230 | MIT OR Apache-2.0 | https://crates.io/crates/serde | Serialization derive | Yes |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 | https://crates.io/crates/serde_json | `--json` output & atomic journal | Yes |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 | https://crates.io/crates/sha2 | SHA-256 verification manifests & plan token | Yes |
| `toml` | 0.8.23 | MIT OR Apache-2.0 | https://crates.io/crates/toml | Declarative recipe parsing | Yes |
| `eframe` | 0.29.1 | MIT OR Apache-2.0 | https://crates.io/crates/eframe | Optional native desktop UI (`--features gui`) | Only with `--features gui` |
| `windows-sys` | 0.59.0 (direct), 0.101.0 (transitive) | MIT OR Apache-2.0 | https://crates.io/crates/windows-sys | Win32 metadata/drive APIs | Yes |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 | https://crates.io/crates/tempfile | Isolated temp fixture tests | No (dev-only) |

All transitive dependencies are locked in `Cargo.lock`. Note: the optional `--features gui` build pulls `epaint_default_fonts 0.29.1`, which embeds default fonts licensed under `OFL-1.1` and `LicenseRef-UFL-1.0` (Ubuntu Font License 1.0) in addition to `MIT OR Apache-2.0`.

## Archived Python M1 Prototype (`docs/archive/python-m1/`)

- **Runtime dependencies:** None (Python 3.12+ stdlib only).
- **Dev-only dependencies:** `mypy` 2.5.0 (MIT), `pytest` 9.2.0 (MIT), `ruff` 0.17.8 (MIT), `setuptools` >=70 (MIT).
