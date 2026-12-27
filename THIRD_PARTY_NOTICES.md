# Third-Party Notices and Prior Art

Offload is an original open-source project licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).

## Policy

1. **Apache-2.0 compatibility:** All bundled or runtime third-party code dependencies must use licenses compatible with Apache-2.0.
2. **No incompatible copyleft code:** GPL-licensed or otherwise incompatible code must **never** be copied, translated, or adapted into this repository.
3. **Mandatory tracking:** Every third-party runtime, build, or documentation dependency introduced in Milestone 1+ must be recorded in this file with its exact name, version, license, and upstream source, and verified by Windows CI license checks.

## Studied Prior Art (No Code Copied)

The following existing tools were reviewed strictly for public behavior, user-experience patterns, and problem-space understanding. **Zero code, scripts, assets, or text was copied or adapted from any of them.**

| Project | Known License | How Referenced | Code Copied? |
| --- | --- | --- | --- |
| `imDema/FreeMove` | GPL-3.0 | Public behavior and concepts only (incompatible with Apache-2.0) | **No** |
| `BytexGrid/NeatShift` | GPL-3.0 | Public behavior and concepts only (incompatible with Apache-2.0) | **No** |
| WizTree | Freeware / Proprietary | Disk-analysis UX concepts only | **No** |
| WinDirStat | GPL | Disk-analysis UX concepts only | **No** |
| BleachBit | GPL | Cleanup UX concepts only | **No** |

## Current Dependencies (Milestone 1)

- **Runtime dependencies:** **None** (Python 3.12+ standard library only).
- **Development-only dependencies** (not bundled in Offload; installed via `pip install -e ".[dev]"`):

| Package | Version | License | Source | Purpose | Bundled in Release? |
| --- | --- | --- | --- | --- | --- |
| `mypy` | 2.5.0 | MIT | https://pypi.org/project/mypy/ | Static type checking | No |
| `pytest` | 9.2.0 | MIT | https://pypi.org/project/pytest/ | Automated test runner | No |
| `ruff` | 0.17.8 | MIT | https://pypi.org/project/ruff/ | Linting and formatting | No |
| `setuptools` | >=70 (build-time) | MIT | https://pypi.org/project/setuptools/ | Build backend | No |

Transitive dev dependencies installed in `.venv`: `ast-serialize`, `colorama`, `iniconfig`, `librt`, `mypy-extensions`, `packaging`, `pathspec`, `pluggy`, `pygments`, `typing-extensions` (dev-only, not runtime).
