# Milestones & Roadmap

> **Current Phase:** Milestone 0 (Design, Specs, Governance & CI Foundation)
> **Related Docs:** [requirements.md](requirements.md) · [architecture.md](architecture.md) · [threat-model.md](threat-model.md) · [prior-art.md](prior-art.md) · [recipe-format.md](recipe-format.md) · [test-plan.md](test-plan.md) · [release-process.md](release-process.md)

## Overview

| Milestone | Summary | Status |
| --- | --- | --- |
| **M0** | Requirements, Architecture, Threat Model & Repository Files | In Progress (Review Pending) |
| **M1** | Read-Only Scanner & Drive Report | Planned |
| **M2** | Rules Engine & Dry-Run Recommendations | Planned |
| **M3** | Local Model & Retrieval for Explanations (Ollama + SQLite FTS5) | Planned |
| **M4** | Three Migration Recipes (Downloads/User Folder, pip Cache, Ollama Models) | Planned |
| **M5** | Cleanup Actions with Confirmation | Planned |
| **M6** | Desktop UI (Thin Shell Over Core Engine) | Planned |
| **M7** | Installer, Release Pipeline & Version `0.1.0` | Planned |

---

## Milestone 0 — Charter, Architecture, Specs, Governance & CI Foundation

- **Status:** In Progress (Review Pending)
- **Goal:** Establish product requirements, threat model, architecture decision records, declarative recipe specification, test plan, release process, community governance, and honest Milestone 0 CI before writing any application code.
- **Deliverables:**
  - Core docs: [requirements.md](requirements.md), [architecture.md](architecture.md), [threat-model.md](threat-model.md), [prior-art.md](prior-art.md)
  - ADRs 0001–0005:
    - [0001-python-sqlite-ollama.md](adr/0001-python-sqlite-ollama.md)
    - [0002-core-engine-cli-first.md](adr/0002-core-engine-cli-first.md)
    - [0003-declarative-recipe-format.md](adr/0003-declarative-recipe-format.md)
    - [0004-sqlite-fts5-before-vectors.md](adr/0004-sqlite-fts5-before-vectors.md)
    - [0005-pyinstaller-inno-setup.md](adr/0005-pyinstaller-inno-setup.md)
  - Specs & QA docs: [recipe-format.md](recipe-format.md), [test-plan.md](test-plan.md), [release-process.md](release-process.md), [milestones.md](milestones.md)
  - Repository & governance templates: `README.md`, `LICENSE` (Apache-2.0), `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `PRIVACY.md`, `AGENTS.md`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `.editorconfig`, `.gitignore`, `.github/ISSUE_TEMPLATE/*`, `.github/pull_request_template.md`, `.github/workflows/ci.yml`
- **Written Acceptance Criteria:**
  - Zero application code, Python source files, tests, or executable recipes exist yet.
  - All 5 exact risk labels and all 8 safety rules are documented consistently across specs and templates.
  - Open questions for the maintainer are explicitly recorded before Milestone 1 begins.
- **Verification Method:** Manual documentation cross-check, YAML syntax validation of `.github/` files, and maintainer review of open questions.

---

## Milestone 1 — Read-Only Scanner & Drive Report

- **Status:** Planned
- **Goal:** Create the Python 3.12+ package skeleton (`pyproject.toml`, `src/`, `tests/`), strictly read-only drive & directory scanner, SQLite snapshot persistence, CLI drive report, and test isolation harness.
- **Deliverables:**
  - `pyproject.toml` with `ruff`, `mypy`, and `pytest` configuration (activating the CI `python-checks` job automatically)
  - Read-only drive discovery (`C:`, `D:`, `E:`, etc.) and recursive scanner capturing logical/allocated size, item counts, timestamps, and NTFS metadata without mutating files
  - Edge-case handlers for junctions, directory/file symlinks, dangling links, link cycles, hard-link deduplication, cloud placeholder attributes (never hydrating), long paths (`> 260`, `\\?\`), locked files, and ACL denials
  - Local SQLite scan snapshot storage (no telemetry) and read-only CLI drive report (`--json` + sanitized terminal output)
  - Safe fixture harness enforcing test isolation (Safety Rule 8)
- **Written Acceptance Criteria:**
  - Scanner performs zero write/delete/move OS calls on scanned targets.
  - Hard links are not double-counted; cloud placeholders are never opened/hydrated; reparse-point cycles terminate cleanly; unreadable subtrees are flagged incomplete.
  - Hard test-harness guard prevents touching any path outside temporary fixtures.
  - `ruff`, `mypy`, and `pytest` pass on `windows-latest`.
- **Verification Method:** CI run on `windows-latest` + unit and NTFS fixture tests (`SR-02`, `SR-06`, `SR-08`, `RP-01..05`, `HL-01..02`, `CP-01..03`, `LP-01..03`, `AE-01..03`) from [test-plan.md](test-plan.md).

---

## Milestone 2 — Rules Engine & Dry-Run Recommendations

- **Status:** Planned
- **Goal:** Implement the deterministic rule engine outputting the 5 exact risk labels, protected-path deny-list, and read-only CLI dry-run recommendations with zero LLM dependency.
- **Deliverables:**
  - Deterministic rule engine enforcing Safety Rules 1, 3, and 4 (protecting `Windows` / `Program Files` unconditionally, mapping unrecognized items to `unknown`)
  - Dry-run recommendation generator explaining matched rules, catches, and official methods using deterministic templates
  - Read-only CLI filtering by risk label, inspecting findings, and exporting sanitized JSON/Markdown reports (ANSI/control escape stripping)
- **Written Acceptance Criteria:**
  - Every item receives exactly one of the 5 exact risk labels.
  - `Windows`, `Program Files`, `Program Files (x86)`, and `ProgramW6432` are always blocked from direct move/delete.
  - Adversarial filenames cannot inject terminal escape sequences or alter risk labels.
  - Works completely offline with no Ollama installed.
- **Verification Method:** Automated rule/CLI tests (`SR-02`, `SR-03`, `SR-04`, `PI-03`, `MA-01..03`) on `windows-latest`.

---

## Milestone 3 — Local Model & Retrieval for Explanations

- **Status:** Planned
- **Goal:** Add an optional, strictly local plain-language explainer powered by loopback Ollama and SQLite FTS5 retrieval (per [0001-python-sqlite-ollama.md](adr/0001-python-sqlite-ollama.md) and [0004-sqlite-fts5-before-vectors.md](adr/0004-sqlite-fts5-before-vectors.md)).
- **Deliverables:**
  - Curated local knowledge base indexed with SQLite FTS5 (BM25 ranking, parameterized queries)
  - Loopback-only Ollama adapter (`127.0.0.1` / `::1`, no redirects, proxy bypass) with configurable timeout and immediate fallback
  - Strict prompt-injection defenses framing filenames/contents as untrusted data
  - Structured allow-list validation ensuring the explainer cannot invent actions, commands, or risk labels
- **Written Acceptance Criteria:**
  - All core scanning, labeling, and dry-run features pass with Ollama absent/stopped (`--no-llm`).
  - Prompt-injection tests (`PI-01`, `PI-02`, `PI-04`) cannot alter deterministic labels, crash FTS5, or emit executable commands.
  - Zero outbound network calls outside loopback.
- **Verification Method:** Prompt-injection tests, mocked-LLM adversarial response tests (`SR-01`), FTS5 sanitization tests, loopback rejection tests, and model-absent suite (`MA-01..03`).

---

## Milestone 4 — Three Migration Recipes (Downloads/User Folder, pip Cache, Ollama Models)

- **Status:** Planned
- **Goal:** Build the schema validator, transactional SQLite move journal, allow-listed engine primitives, rollback engine, and the first 3 declarative migration recipes using each app's supported method.
- **Deliverables:**
  - Finalized recipe JSON Schema and strict validator implementing [recipe-format.md](recipe-format.md) (rejecting unknown keys, shell strings, disallowed paths, missing `[undo]`)
  - Lifecycle orchestrator: `detect -> preflight -> copy (staging) -> verify -> switch over -> test -> offer to remove original`
  - Crash-recovery journal (WAL, `synchronous=FULL`) & rollback implementation
  - First 3 declarative recipes:
    1. User folder (`Downloads` or `Documents` — per maintainer decision) via Windows Known Folder API
    2. `pip` cache (`PIP_CACHE_DIR` / `pip config`)
    3. Ollama models (`OLLAMA_MODELS`)
- **Written Acceptance Criteria:**
  - Zero shell execution or embedded script support exists in the recipe engine.
  - Every mutating change requires preview + explicit confirmation.
  - Copy targets a staging directory on the target drive and `checksum_verify` passes **before** switch-over executes.
  - Fault injection at all 7 lifecycle stages recovers or rolls back cleanly without data loss.
- **Verification Method:** Schema test matrix (`RS-01..10`), interruption matrix (`IR-01..07`), and disposable Windows VM integration tests (`vm_only`) for the 3 recipes.

---

## Milestone 5 — Cleanup Actions with Confirmation

- **Status:** Planned
- **Goal:** Implement safe, separately confirmed cleanup actions (including Stage 7 original-folder removal after successful migration and approved `usually safe to remove` / acknowledged `safe with a catch` cleanup flows).
- **Deliverables:**
  - Non-following link-safe deletion engine verifying manifest match and ancestor reparse tags immediately before removal (Safety Rules 6 & TOCTOU defense)
  - Separate confirmation prompt binding confirmation token to `plan_sha256` and displaying Recycle Bin size-limit warnings
  - Hard-link reclaim reporting accurately distinguishing removed link count vs. freed disk bytes
- **Written Acceptance Criteria:**
  - Cleanup is never automatic and never runs for `unknown`, `do not touch`, or `Windows`/`Program Files` paths.
  - Swapped symlink/junction TOCTOU tests abort without following links into deletion.
  - Hard-link sibling files remain intact after cleanup of one link.
- **Verification Method:** Security/TOCTOU tests (`SR-02`, `SR-03`, `SR-04`, `SR-06`, `HL-02`, `IR-07`, `AE-03`) on fixtures and disposable Windows VM.

---

## Milestone 6 — Desktop UI (Thin Shell Over Core Engine)

- **Status:** Planned
- **Goal:** Deliver an approachable Windows desktop GUI layered strictly over the existing core engine (per [0002-core-engine-cli-first.md](adr/0002-core-engine-cli-first.md)).
- **Deliverables:**
  - GUI views for disk overview, risk-label filter, item explanation, migration preview, step-by-step progress, rollback, and opt-in cleanup confirmation
  - Safe display/escaping of untrusted filenames and paths
  - Keyboard navigation and basic accessibility review
- **Written Acceptance Criteria:**
  - UI contains no duplicated rule or migration logic (thin shell only).
  - Read-only default state is visually unmistakable; every mutating step displays full preview + explicit confirmation.
  - Works smoothly with zero LLM installed.
- **Verification Method:** UI smoke tests, preview/confirmation safety checks, and manual walkthrough on a disposable Windows VM.

---

## Milestone 7 — Packaging, Installer, Security Audit & `0.1.0` Public Beta

- **Status:** Planned
- **Goal:** Package Offload for Windows users who do not have Python installed, verify clean install/uninstall, complete supply-chain/license audits, and release `0.1.0` after human approval.
- **Deliverables:**
  - PyInstaller build + Inno Setup installer per [0005-pyinstaller-inno-setup.md](adr/0005-pyinstaller-inno-setup.md) and [release-process.md](release-process.md)
  - Clean uninstall verification (no leftover installer files/links; honors user data choice)
  - `THIRD_PARTY_NOTICES.md` update, Apache-2.0 license audit, `pip-audit`, SBOM, and `SHA256SUMS.txt`
  - Draft `0.1.0` release notes and maintainer review package
- **Written Acceptance Criteria:**
  - Runs on a clean Windows VM with no Python and no Ollama installed.
  - Zero telemetry confirmed.
  - Clean install, smoke test, and uninstall verified with written evidence.
  - Explicit human maintainer approval recorded before tagging/publishing.
- **Verification Method:** Release verification gate in [test-plan.md](test-plan.md#6-release-verification-gate) and [release-process.md](release-process.md#7-release-execution-checklist--human-approval-gate).

---

## Assumptions

1. Offload is a **Windows-only** tool targeting standard NTFS user workstations (cross-platform support is out of scope for `0.x`).
2. Development and automated tests run on **Python 3.12+** (matching `windows-latest` CI and standard-library `tomllib`).
3. The project is licensed under **Apache-2.0**; all runtime dependencies must be Apache-2.0 compatible (no unapproved GPL/AGPL code).
4. **Zero telemetry**: Offload never phones home, never uploads filenames/paths, and only communicates over `localhost` when the user explicitly enables Ollama.
5. **Local-first & LLM-optional**: Users without Ollama (or with limited hardware) receive the full core value of deterministic scanning, risk labeling, and recipe-guided migration.
6. Milestone 0 contains **documentation, specs, governance, and CI scaffolding only** — no application code or executable recipes.
7. All OS-level destructive/migration testing occurs exclusively inside temporary fixture folders or disposable Windows VMs.

## Open Questions for Maintainer

1. **Copyright holder name:** Exact name/entity to place in `LICENSE`, notices, and PyInstaller version metadata.
2. **Security & Code of Conduct contact email:** Address to publish in `SECURITY.md`, `CODE_OF_CONDUCT.md`, and `.github/ISSUE_TEMPLATE/config.yml`.
3. **GitHub repository slug:** Final `owner/repo` slug for links in issue templates, badges, and release docs.
4. **Recipe serialization format:** Confirm **TOML** (proposed in [recipe-format.md](recipe-format.md) and [0003-declarative-recipe-format.md](adr/0003-declarative-recipe-format.md)) vs YAML vs JSON.
5. **Minimum supported Windows version:** Windows 10 22H2+ (x64) vs Windows 11 only.
6. **First user-folder recipe target:** `Downloads` vs `Documents` as the primary Milestone 4 Known Folder recipe.
7. **CLI framework choice:** Python stdlib `argparse` vs `typer` vs `click` (Milestone 1–2).
8. **Desktop UI toolkit preference:** Toolkit choice for the Milestone 6 thin shell (e.g., PySide6/Qt, wxPython, Tkinter/ttk, or local webview).
9. **Code signing certificate availability:** Whether a signing certificate or SignPath.io open-source signing will be available for Milestone 7, or whether `0.1.0` ships unsigned with SHA-256 checksums and a SmartScreen notice.
10. **Local git initialization:** Whether to run `git init` locally now to prepare Milestone 0 for its first commit (still with no remote or push until approved).
