# ADR-0005: Windows Distribution via PyInstaller and Inno Setup

- **Status:** Proposed
- **Date:** 2026-12-27
- **Related:** [requirements.md](../requirements.md) · [architecture.md](../architecture.md) · [ADR-0001](./0001-python-sqlite-ollama.md)

## Context

End users on Windows 10/11 should be able to install and run Offload without manually installing Python, managing virtual environments, or troubleshooting `PATH` conflicts. At the same time, the installer must respect our least-privilege posture (NFR-5: per-user install without requiring Administrator by default), cleanly include static assets (declarative recipes, KB docs, checksum manifests), and support clean uninstallation without touching user data or prior scan DBs unexpectedly.

## Decision

Target **PyInstaller** (preferring `--onedir` layout for faster startup and fewer antivirus heuristics than `--onefile` self-extraction, to validate during packaging milestone) wrapped in an **Inno Setup** Windows installer configured for **per-user installation** under `%LOCALAPPDATA%` by default.

(Developers and power users continue to have direct Python/pip source installation as a first-class workflow.)

## Alternatives Considered

- **Nuitka:**
  - *Pros:* Compiles Python to C/native binaries; potentially faster runtime and smaller footprint than PyInstaller; sometimes fewer AV false positives.
  - *Cons:* Longer CI build times, requires a C compiler toolchain, and trickier dynamic-import troubleshooting. Strong candidate if PyInstaller runs into AV or size issues.
- **MSIX packaging:**
  - *Pros:* Modern Windows Store-friendly distribution, clean install/uninstall isolation, built-in signing integration.
  - *Cons:* Filesystem virtualization and container restrictions can interfere with CLI tooling, inspecting arbitrary drives/reparse points, and interacting cleanly with external user tools; requires a signing certificate even for local sideloading tests.
- **pip / pipx / winget-only distribution:**
  - *Pros:* Very simple for developers.
  - *Cons:* Requires Python for `pip`/`pipx`; not suitable for general Windows users. (Note: `winget` can still distribute the Inno Setup installer later.)
- **PyInstaller `--onefile`:**
  - *Pros:* Single `.exe` artifact.
  - *Cons:* Extracts to `%TEMP%` on every launch (slower startup, extra disk churn on a full `C:` drive—ironic for Offload!) and triggers significantly more antivirus false positives.

## Consequences

### Positive
- Familiar, mature, well-documented Windows packaging pipeline requiring zero pre-installed Python for end users.
- `--onedir` + Inno Setup avoids unpacking Python into `%TEMP%` on every run (better when `C:` is nearly full) and yields clean install/uninstall records.
- Inno Setup natively supports per-user non-elevated installs (`PrivilegesRequired=lowest`), matching NFR-5.
- Clean separation makes it straightforward to distribute the SHA-256 asset manifest alongside bundled recipes and KB docs.

### Negative / Trade-offs
- PyInstaller bundles are larger than native binaries (expect tens of MB depending on dependencies).
- Unsigned PyInstaller executables frequently trigger **Windows SmartScreen warnings and antivirus false positives**; public releases will need code signing (e.g., open-source signing program or EV/OV certificate) and false-positive testing.
- Must verify bundled SQLite version supports FTS5 on target Windows build runners.

## Safety & License Impact

- **Safety:** Per-user install aligns with **NFR-5** (least privilege). Deterministic SHA-256 checksums for release installers and bundled recipes/KB assets help mitigate tampering (**Threat T-11**). Avoiding `--onefile` prevents unnecessary writes to `%TEMP%`.
- **License:** PyInstaller uses a GPL-2.0+ license with a **bootloader exception** permitting distribution of applications built with it under any license (including Apache-2.0), provided the bootloader itself isn't modified in a conflicting way. Inno Setup uses its own permissive modified BSD-style license allowing free commercial/open-source distribution. Both should be re-verified during the release license audit (NFR-13).

## Revisit Triggers

- Unacceptable antivirus false-positive rates or SmartScreen friction during pre-release testing (evaluate Nuitka, code signing, or alternative packaging).
- Bundle size grows excessively (e.g., > 100 MB compressed) due to transitive dependencies.
- Introduction of a future desktop UI shell requires a different packaging tool (e.g., Tauri/MSIX/WiX) or multi-binary layout.
