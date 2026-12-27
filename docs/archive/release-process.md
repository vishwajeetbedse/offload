# Release Process

> **Status:** Milestone 0 policy (first release target is `0.1.0` in Milestone 7)
> **Related ADR:** [0005-pyinstaller-inno-setup.md](adr/0005-pyinstaller-inno-setup.md)
> **Related Docs:** [milestones.md](milestones.md) · [test-plan.md](test-plan.md) · [threat-model.md](threat-model.md)

## 1. Versioning Policy (Semantic Versioning, Pre-1.0)

Offload follows [Semantic Versioning 2.0.0](https://semver.org/): `MAJOR.MINOR.PATCH`.

- **Pre-1.0 (`0.x.y`) rules:**
  - `0.1.0` is the target initial public beta release (Milestone 7).
  - Minor bumps (`0.x.0`) introduce new features, recipes, or potentially breaking CLI/schema changes (explicitly highlighted in `CHANGELOG.md`).
  - Patch bumps (`0.x.y`) contain backwards-compatible bug fixes, documentation updates, and security patches.
- **Stable (`1.0.0+`)** will follow once the core engine, recipe schema, and installer format are proven stable by real-world beta feedback.
- Pre-release tags use standard SemVer suffixes (e.g., `0.1.0-alpha.1`, `0.1.0-rc.1`).

## 2. Commit Convention

All commits to `main` follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/):

- `feat:` — new user-facing capability or recipe
- `fix:` — bug fix
- `docs:` — documentation-only changes
- `test:` — tests without production behavior change
- `refactor:` — code restructuring with no behavior change
- `build:` / `ci:` — packaging, PyInstaller/Inno Setup, GitHub Actions
- `chore:` — maintenance tasks
- `perf:` — performance improvements
- Breaking changes append `!` (e.g., `feat!:`) or include a `BREAKING CHANGE:` footer.

## 3. Branch, PR & Review Flow

1. Work occurs on short-lived feature branches (never direct pushes to `main`).
2. Every PR completes `.github/pull_request_template.md`, including exact commands run and test results (**never claim unrun tests passed**).
3. All required CI checks in `.github/workflows/ci.yml` must pass on `windows-latest`.
4. **Independent reviewer sign-off** is required before merge — especially for changes touching safety rules, recipe schema, migration primitives, deletion logic, or installer scripts.
5. `CHANGELOG.md` is updated under `[Unreleased]` as notable changes land, then promoted to the versioned section during release preparation.

## 4. Build Pipeline Plan

Per [0005-pyinstaller-inno-setup.md](adr/0005-pyinstaller-inno-setup.md):

1. **Frozen application build (PyInstaller):**
   - Build from a clean checkout using pinned dependencies (lockfile/hashed requirements) on Windows x64.
   - Embed accurate version info (matching the SemVer tag), Apache-2.0 license notice, and `THIRD_PARTY_NOTICES.md`.
   - Smoke-test the built executable on a disposable Windows VM with **no Python and no Ollama installed**.
2. **Windows installer build (Inno Setup):**
   - Package the PyInstaller output into a versioned installer (`offload-<version>-windows-x64-setup.exe`).
   - Support clean, non-invasive installation and uninstallation.
   - Verify **clean uninstall** in a disposable Windows VM:
     - No leftover binaries, shortcuts, or installer-created symlinks/registry entries remain.
     - Explicitly honors the user's choice regarding keeping or removing Offload's own local DB/logs.
     - **Never** touches migrated user folders or application data directories.
3. **Standalone portable archive (optional):**
   - Optional `.zip` bundle containing the PyInstaller directory build plus `LICENSE` and `THIRD_PARTY_NOTICES.md` (to be confirmed during Milestone 7).

## 5. Reproducibility & Artifact Integrity

- **Pinned toolchain & dependencies:** Record exact Python version, PyInstaller version, Inno Setup version, and locked dependency hashes used to produce each release.
- **Clean build environment:** Release artifacts are produced from a clean, tagged checkout (or dedicated release CI workflow) with no untracked files.
- **SHA-256 checksums:** Generate and publish `SHA256SUMS.txt` covering every release artifact (installer, optional portable zip, SBOM). Verify checksums independently after downloading before promoting a draft release.

### Code Signing Decision (Placeholder — Open Question)

> **Status:** Undecided. Tracked in [milestones.md](milestones.md#open-questions-for-maintainer).

Options to evaluate prior to Milestone 7:
- **Option A:** Free open-source code signing (e.g., SignPath.io Foundation, subject to eligibility and review).
- **Option B:** Purchased OV/EV code-signing certificate (cost + key custody requirements).
- **Option C:** Unsigned `0.1.0` beta release with prominent SHA-256 checksum verification instructions and honest Windows SmartScreen notice.

Until decided, no claim of signed binaries may appear in docs or release notes.

## 6. Supply-Chain, SBOM & License Audit Gate

Before drafting any release, the following checks MUST pass:

1. **License audit:** Confirm all bundled dependencies are compatible with **Apache-2.0** (no unapproved GPL/AGPL copyleft dependencies).
2. **`THIRD_PARTY_NOTICES.md`:** Regenerate/verify attribution notices match every bundled runtime library (including PyInstaller-collected dependencies and any bundled assets).
3. **Vulnerability scan:** Run `pip-audit` against the pinned release environment; triage and resolve or document any high/critical findings.
4. **SBOM generation:** Produce a machine-readable Software Bill of Materials (e.g., CycloneDX or SPDX JSON) for the release artifact set and attach it to the release.
5. **Zero-telemetry check:** Verify the packaged artifact makes zero outbound network requests (only optional `localhost` connections to Ollama when explicitly enabled).

## 7. Release Execution Checklist & Human Approval Gate

> **MANDATORY HUMAN APPROVAL GATE:** No agent or automated script may create a release tag, push to a remote repository, publish a GitHub Release, or upload packages/installers without **explicit human maintainer approval** for that exact release.

1. Confirm all milestone acceptance criteria and [test-plan.md](test-plan.md#6-release-verification-gate) VM tests are complete and recorded.
2. Update `CHANGELOG.md` and version metadata (`pyproject.toml`, installer script).
3. Run license audit, `THIRD_PARTY_NOTICES.md` refresh, `pip-audit`, and SBOM generation.
4. Build PyInstaller output and Inno Setup installer; generate `SHA256SUMS.txt`.
5. Run clean install -> smoke test -> clean uninstall verification on a disposable Windows VM.
6. Draft release notes (highlights, supported recipes, known limitations, checksums, SmartScreen/signing status, Apache-2.0 notice).
7. **Stop and obtain explicit maintainer approval.**
8. After approval: create annotated git tag (`vX.Y.Z`), push tag, publish GitHub Release with installer, checksums, and SBOM, and independently verify downloaded checksums.

## 8. Post-Release Issues & Security Advisories

- Security vulnerabilities are handled privately per [SECURITY.md](../SECURITY.md) — never publicly disclosed before a fix or advisory is ready.
- Critical safety bugs (e.g., risk mislabeling or unsafe cleanup) trigger an immediate warning in the release notes, marking the affected release as deprecated/yanked if needed, and shipping a patched `0.x.(y+1)` release.
