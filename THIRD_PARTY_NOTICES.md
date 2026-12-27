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

## Current Dependencies (Milestone 0)

**None.** Milestone 0 contains specification, design, and governance documentation only and introduces **zero** runtime or third-party code dependencies.

## Dependency Ledger (Template for Milestone 1+)

When Milestone 1 introduces `pyproject.toml` and dependencies, record each approved dependency here:

| Package | Version | License | Source | Purpose | Bundled in Release? |
| --- | --- | --- | --- | --- | --- |
| _TBD in Milestone 1_ | — | — | — | — | — |
