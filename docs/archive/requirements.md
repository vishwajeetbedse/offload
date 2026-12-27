# Offload — Requirements Specification

**Status:** Draft (Milestone 0 Baseline)  
**Date:** 2026-12-27  
**License:** Apache-2.0  
**Related:** [architecture.md](./architecture.md) · [threat-model.md](./threat-model.md) · [prior-art.md](./prior-art.md) · [adr/README.md](./adr/README.md)

---

## 1. Product Summary

**Offload** is a local-first, open-source Windows tool that helps users understand where their disk space is going and safely move supported data to another drive. It provides:

1. **Drive & space visibility:** Reports how full each connected drive is (`C:`, `D:`, `E:`, and any others) and breaks down what is consuming space.
2. **Deterministic risk labeling:** Classifies items with one of five exact risk labels (`usually safe to remove`, `safe with a catch`, `remove by the official method`, `do not touch`, or `unknown`).
3. **Supported-method relocation:** Recommends items that can be moved to another drive and executes moves using each application's supported/native method rather than blindly replacing arbitrary folders with symlinks or junctions.
4. **Plain-language local explanations:** Explains findings, risks, and move plans in plain language using an optional local language model (Ollama) grounded via retrieval over a local knowledge base.

Offload must scan, report, classify, and provide rule-based advice **even when no local model is installed or running**. Nothing about the user's files, paths, drive layout, or usage leaves the device. There is **no telemetry**.

---

## 2. Target Users & Operating Context

- Windows 10 (64-bit, 22H2+) and Windows 11 (64-bit) desktop and laptop users facing low space on `C:` (or another drive) with one or more secondary drives available.
- Developers, creators, and general users who store large caches, model weights, package stores, or user folders and want clear, safe, reversible guidance without risking Windows stability.
- Contributors building and maintaining deterministic classification rules, declarative migration recipes, and local knowledge base entries.

---

## 3. Non-Negotiable Safety Rules (SR-1 through SR-8)

These invariants govern every requirement, design decision, recipe, and future UI workflow. No feature, optimization, or model output may relax them.

| ID | Safety Rule | Enforcement Mechanism |
| --- | --- | --- |
| **SR-1** | **Deterministic rules decide risk labels and allowed actions.** The local model only explains results and selects from existing, validated recipes. It never writes or executes commands. | Strict architectural separation between `rules`/`recipes` (authoritative) and `explainer` (advisory). Structured output validation against an allow-list of recipe IDs. |
| **SR-2** | **The default is read-only.** Every state-changing operation requires a preview (showing exact source, destination, method, steps, and rollback notes) and explicit user confirmation. | Default CLI commands perform no writes to user drives. Mutating operations require an explicit preview/confirm workflow and cannot be auto-triggered by flags hidden behind explanations. |
| **SR-3** | **Never delete or move anything under `Windows` or `Program Files` directly.** Point to the official method instead. | Hard-coded protected-path deny-list checked before any mutation (`%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramW6432%`, plus canonicalized volume-root checks). Classified as `remove by the official method` or `do not touch`. |
| **SR-4** | **`unknown` means untouched.** | Any path, item, or application state that does not match a deterministic rule defaults to `unknown`, for which no automated move or delete action is permitted. |
| **SR-5** | **Every move follows the 7-stage protocol:** `detect` → `preflight` (free space, app closed, target is a suitable drive) → `copy` → `verify` → `switch over` → `test` → and only then `offer to remove the original`. Each step is logged and reversible up to that last one. | Durable SQLite transaction journal ([architecture.md](./architecture.md#5-seven-stage-move-state-machine)). Final removal of the original is a separate, explicitly confirmed step after verification and post-switch test succeed. |
| **SR-6** | **Handle NTFS/Windows filesystem edge cases safely.** Properly handle junctions, symlinks, hard links, cloud placeholder files, long paths, and access errors. Never follow a link into a deletion. | Reparse-point detection (`FILE_ATTRIBUTE_REPARSE_POINT`), never recursing through directory links into mutation/deletion, file-ID hard-link deduplication, cloud placeholder attribute checks, extended-length paths (`\\?\`), graceful ACL error recording. |
| **SR-7** | **Treat file names and file contents as untrusted data, never as instructions.** | Delimited/escaped prompt framing, strict structured output validation, no shell interpolation, no dynamic code execution, and complete independence of `rules` from LLM output. |
| **SR-8** | **Development and tests use temporary fixture folders or a virtual machine.** Never run a delete or move against real user drives during development or automated testing. Ask the maintainer before any command that changes anything outside the repository. | Test harness isolation policy, root-guard assertions in future mutating code paths, and code review gates. |

---

## 4. Risk Label Taxonomy

Every scanned item presented as a recommendation or entry classification receives **exactly one** of these five canonical labels:

| Exact Risk Label | Definition | Typical Examples | Default Allowed Actions |
| --- | --- | --- | --- |
| `usually safe to remove` | Ephemeral, regenerable data whose removal causes no permanent data loss and does not break the OS or apps (though apps may re-download or rebuild it). | Package caches when idle (e.g., pip cache), stale temporary files in user-owned temp dirs, shader/build caches. | Read-only report; explain; recommend official cleanup or recipe-backed move/clear after preview & confirmation (never under `Windows` or `Program Files`). |
| `safe with a catch` | Data that can generally be cleaned or relocated, but carries a meaningful trade-off (e.g., loss of offline access, slow rebuild, signed-out sessions, version history loss, or backup impact). | Local LLM model weights, browser caches, virtual environment caches, Recycle Bin contents, download archives. | Read-only report; surface the specific catch in plain language; allow recipe-backed move (via 7-stage protocol) or guided removal only after explicit confirmation acknowledging the catch. |
| `remove by the official method` | Items managed by Windows or an application's own installer/settings/uninstaller where direct deletion or manual relocation risks corruption, update failures, or orphaned state. | Installed desktop apps, Windows Store/MSIX packages, WinSxS/component store, `Windows` / `Program Files` contents, Windows Update cache, Windows Known Folders (via official API), WSL2 virtual disks (managed via `wsl` export/import or settings). | Read-only report; point to the official method/command/Settings page. **No direct delete or manual move by Offload.** Recipe-backed invocation of the official OS/app API (outside `Windows`/`Program Files`) is allowed only after preview & explicit confirmation. |
| `do not touch` | Critical OS, boot, recovery, security, or core system metadata required for Windows stability, bootability, encryption, or filesystem integrity. | `Windows\System32`, EFI/boot partitions, `$MFT`/NTFS metadata, `pagefile.sys`/`hiberfil.sys` (unless via official Windows power/memory settings), BitLocker metadata, active system hives. | Read-only report only. **Strictly blocked from any move or delete action.** |
| `unknown` | Any file, folder, or artifact not confidently matched by a deterministic rule (or where metadata could not be read reliably). | Custom user folders, unrecognized app data directories, opaque binary blobs, items skipped due to ACL errors. | Read-only report only. **`unknown` means untouched** (SR-4). User may inspect details or contribute a future rule. |

---

## 5. Functional Requirements

### 5.1 Drive Discovery & Space Analysis

- **FR-1:** Enumerate all accessible logical drives (`C:`, `D:`, `E:`, etc.) and report capacity, used space, free space, filesystem type (e.g., NTFS, ReFS, exFAT, FAT32), drive type (fixed, removable, network, RAM disk), volume serial number, and health/suitability flags for offload targets.
- **FR-2:** Perform a read-only recursive scan of selected drives or directories, computing logical size, allocated/on-disk size (where determinable), item count, and largest contributors down to configurable depth/thresholds.
- **FR-3:** Detect and handle NTFS/Windows filesystem edge cases without crashing or misreporting:
  - Directory junctions (`IO_REPARSE_TAG_MOUNT_POINT`) and symbolic links (`IO_REPARSE_TAG_SYMLINK`) — record target metadata and never loop infinitely or double-count target trees.
  - Hard links (`nNumberOfLinks > 1`) — track volume + file ID to avoid double-counting unique on-disk bytes within a scan scope.
  - Cloud placeholder files (OneDrive / Cloud Files API attributes `FILE_ATTRIBUTE_OFFLINE`, `FILE_ATTRIBUTE_RECALL_ON_OPEN`, `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`) — flag them and **never trigger hydration (download)** during scanning.
  - Long paths exceeding `MAX_PATH` (260 characters) via extended-length path handling (`\\?\`).
  - Permission/access errors (`ERROR_ACCESS_DENIED`), sharing violations, and disappeared files — record as structured scan warnings and continue scanning.
- **FR-4:** Persist scan snapshots and volume metadata in a local SQLite database so users can compare results across scans, query quickly, and inspect prior snapshots offline without re-scanning immediately.
- **FR-5:** Respect a least-privilege posture: scanning, reporting, and classification must work as a standard (non-Administrator) user, clearly reporting any areas inaccessible without elevation rather than requiring Administrator by default.

### 5.2 Deterministic Classification & Rules

- **FR-6:** Evaluate scanned paths against a versioned, deterministic ruleset to assign exactly one of the five canonical risk labels (Section 4), a rule ID, a plain-language rationale template, and (when applicable) a reference to an official method or a declarative migration recipe.
- **FR-7:** Enforce the protected-path deny-list (`Windows`, `Program Files`, `Program Files (x86)`, `ProgramW6432`, and related OS-critical roots) unconditionally before any rule can mark an item movable or removable.
- **FR-8:** Support fallback behavior where any unmatched or ambiguously matched path is labeled `unknown` and marked non-actionable.
- **FR-9:** Produce deterministic, rule-based advice and summaries for every finding with **zero dependency on Ollama or any language model**.

### 5.3 Declarative Recipes & Supported-Method Moves

- **FR-10:** Define migration and official-method guidance using a versioned, declarative recipe format (see [ADR-0003](./adr/0003-declarative-recipe-format.md)) — no arbitrary executable script blobs downloaded or generated at runtime.
- **FR-11:** Prefer each application's supported/native migration method (e.g., `OLLAMA_MODELS` environment variable for Ollama models, `pip config` / `PIP_CACHE_DIR` for pip cache, Windows Known Folder Move / `SHSetKnownFolderPath` for supported user folders) over generic filesystem link redirection.
- **FR-12:** Before any mutation, generate an immutable **move plan preview** detailing: recipe ID/version, source path, destination path, estimated bytes, target drive free space and filesystem compatibility, required app state (must be closed), exact switch-over mechanism, verification checks, rollback steps, and confirmation that original removal is deferred to a separate final step.
- **FR-13:** Execute every move strictly through the 7-stage transaction protocol (`detect` → `preflight` → `copy` → `verify` → `switch over` → `test` → `offer to remove original`), logging each stage transition and outcome durably in SQLite (SR-5).
- **FR-14:** Support pre-removal rollback for any interrupted or failed move (and user-requested undo prior to Stage 7 original removal), restoring the application configuration to its recorded prior state without deleting copied or original data unexpectedly.
- **FR-15:** Detect and resume or cleanly recover incomplete transactions left behind by crashes, forced exits, or power loss on next launch.
- **FR-16:** Gate Stage 7 (removing the original copy) behind a separate, explicit user confirmation **only after** both `verify` and `test` succeed. Never delete through a symlink, junction, or reparse point (SR-6).
- **FR-17:** Support dry-run / simulation mode that exercises `detect` and `preflight` (and prints the full plan for all 7 stages) without making any filesystem or configuration change.

### 5.4 Local Retrieval & Plain-Language Explanations

- **FR-18:** Maintain a curated local knowledge base (documentation cards for Windows locations, risk explanations, official methods, catches, and supported move procedures) indexed with SQLite FTS5 (see [ADR-0004](./adr/0004-sqlite-fts5-before-vectors.md)).
- **FR-19:** Optionally connect to a local Ollama instance strictly over loopback (`127.0.0.1` / `localhost`) to turn deterministic findings, rule rationales, and retrieved knowledge-base excerpts into clear plain-language explanations.
- **FR-20:** When the user asks a natural-language question (e.g., *"What can I safely move off C:?"*), allow the local model to rank or select **only from existing, schema-validated, allow-listed recipe IDs** relevant to the user's current scan results. The core engine re-validates every selected ID against deterministic rules before presenting it.
- **FR-21:** Clearly label model-generated text as AI-assisted explanation, show the underlying deterministic risk label and source citations from the local knowledge base, and gracefully degrade to rule-based text if Ollama is absent, stopped, times out, or returns invalid output.
- **FR-22:** Treat all filenames, directory names, file metadata, and any read content as untrusted data when constructing prompts or rendering terminal/UI output (SR-7).

### 5.5 CLI-First Interface & Future UI Readiness

- **FR-23:** Provide a headless core library/engine and a CLI interface as the primary Milestone 1–N interface (see [ADR-0002](./adr/0002-core-engine-cli-first.md)).
- **FR-24:** Support both human-readable output and stable, structured JSON output (`--json` or equivalent) for automation, testing, and future desktop UI consumption.
- **FR-25:** Provide machine-readable exit codes distinguishing success, read-only warnings/partial scans, preflight rejection, user cancellation, and unexpected failures.

---

## 6. Non-Functional Requirements

| ID | Category | Requirement / Target | Notes |
| --- | --- | --- | --- |
| **NFR-1** | **Privacy** | Zero file paths, names, sizes, hashes, drive serials, prompts, or scan artifacts leave the device. | Loopback-only Ollama communication; no external API calls by default. |
| **NFR-2** | **Telemetry** | Zero telemetry, analytics, crash-upload phoning home, or silent update checks. | Any future update check must be strictly opt-in or manual. |
| **NFR-3** | **Offline Operation** | Full scan, report, rule-based advice, FTS5 retrieval, and recipe execution work 100% offline. | Optional Ollama works offline once a model is pulled locally by the user. |
| **NFR-4** | **Platform Support** | Windows 10 (64-bit, 22H2+) and Windows 11 (64-bit). | Secondary support for running pure-logic unit tests on fixture directories; Windows-specific tests run in a Windows VM or fixture sandbox (SR-8). |
| **NFR-5** | **Least Privilege** | Core scanning, reporting, FTS5 retrieval, and user-scoped moves do not require Administrator elevation. | Only surface elevation prompts if a specific, user-confirmed supported recipe explicitly requires it (never by default). |
| **NFR-6** | **Scan Performance** *(initial target to validate)* | Enumerate 100,000 entries on an SSD in ≤ 15 s (cold) and ≤ 5 s (warm OS cache) without exhausting RAM. | Initial engineering target; validate via benchmark suite on fixture trees in Milestone 1+. |
| **NFR-7** | **Memory Budget** *(initial target to validate)* | Core CLI scan peak RSS ≤ 256 MB for a 1M-entry scan (streaming writes to SQLite). | Avoid holding full directory trees in memory. |
| **NFR-8** | **Storage Overhead** *(initial target to validate)* | SQLite snapshot DB ≤ ~100–200 MB per 1M indexed entries (with periodic pruning options). | Tune indexes and column widths during benchmarking. |
| **NFR-9** | **Explanation Latency** *(initial target to validate)* | Rule-based explanation ≤ 100 ms; FTS5 retrieval ≤ 50 ms; optional Ollama explanation configurable timeout (default ≤ 30 s) with immediate fallback. | Never block scanning or safety checks on LLM latency. |
| **NFR-10** | **Reliability & Durability** | Transaction journal uses SQLite WAL mode with synchronous writes at every stage boundary of the 7-stage protocol. | Survives process kill or power loss without corrupting move state. |
| **NFR-11** | **Accessibility & Clarity** | Plain-language output avoids unexplained jargon; CLI output avoids relying solely on color to convey risk labels. | Risk labels are always printed verbatim as text. |
| **NFR-12** | **Packaging** *(initial target to validate)* | Standalone Windows distribution via PyInstaller + Inno Setup (see [ADR-0005](./adr/0005-pyinstaller-inno-setup.md)) requiring no pre-installed Python runtime for end users. | Subject to antivirus false-positive & code-signing validation before public release. |
| **NFR-13** | **License & Supply Chain** | Apache-2.0 repository license; zero GPL/copyleft or proprietary code copied or adapted. | Track third-party Python/packaging dependencies and verify license compatibility. |

---

## 7. Out of Scope / Non-Goals

To keep Offload safe, focused, and maintainable, the following are explicitly **out of scope**:

- **Moving or deleting inside `Windows`, `Program Files`, `Program Files (x86)`, or `ProgramW6432` directly.** Offload only reports and points to official methods (SR-3).
- **Generic blind symlinking/junctioning of arbitrary applications or OS folders** as a default strategy (unlike FreeMove/NeatShift; see [prior-art.md](./prior-art.md)).
- **Windows Registry cleaners, "PC booster" tweaks, or driver uninstallers.**
- **Modifying cloud sync client internals** (e.g., OneDrive, Dropbox, Google Drive local database hacks or forcing hydration/dehydration behind the client's back).
- **LLM-generated scripts, shell commands, or autonomous agent execution.** The model never runs commands or modifies files (SR-1).
- **Cloud-hosted LLM APIs or remote telemetry services** in the core tool.
- **Unattended/background auto-deletion** or scheduled silent cleanups (violates SR-2).
- **Cross-platform (macOS/Linux) migration recipes** — while core data structures remain clean Python, Windows is the sole target platform.
- **Replacing dedicated disk-imaging/backup software** or full antivirus/malware scanning.
- **Guaranteed bit-level erasure / forensic shredding** — deferred removal uses standard OS deletion APIs only after explicit confirmation.

---

## 8. Requirement Traceability Matrix (Safety Rules)

| Safety Rule | Key Requirements | Architecture / Threat Model |
| --- | --- | --- |
| SR-1 | FR-6, FR-9, FR-20, FR-21 | [architecture.md §6](./architecture.md#6-local-ollama-integration--prompt-safety), [threat-model.md T-01/T-02](./threat-model.md#4-stride-threat-analysis) |
| SR-2 | FR-2, FR-12, FR-16, FR-17 | [architecture.md §5](./architecture.md#5-seven-stage-move-state-machine), [threat-model.md T-10](./threat-model.md#4-stride-threat-analysis) |
| SR-3 | FR-7, Section 4, Section 7 | [architecture.md §4](./architecture.md#4-windows-filesystem-handling-strategy), [threat-model.md T-05](./threat-model.md#4-stride-threat-analysis) |
| SR-4 | FR-8, Section 4 | [architecture.md §2](./architecture.md#core-engine-modules), [threat-model.md T-03](./threat-model.md#4-stride-threat-analysis) |
| SR-5 | FR-13, FR-14, FR-15, FR-16, NFR-10 | [architecture.md §5](./architecture.md#5-seven-stage-move-state-machine), [threat-model.md T-08/T-09](./threat-model.md#4-stride-threat-analysis) |
| SR-6 | FR-3, FR-16 | [architecture.md §4](./architecture.md#4-windows-filesystem-handling-strategy), [threat-model.md T-04/T-06/T-07](./threat-model.md#4-stride-threat-analysis) |
| SR-7 | FR-20, FR-22 | [architecture.md §6](./architecture.md#6-local-ollama-integration--prompt-safety), [threat-model.md T-01](./threat-model.md#4-stride-threat-analysis) |
| SR-8 | NFR-4 | Development & test isolation policy (no real user drives) |

---

## 9. Open Questions to Validate in Future Milestones

1. **First-wave supported recipes (Milestone 4):** The planned Milestone 4 recipes are: (a) `Downloads` or another user Known Folder via `SHSetKnownFolderPath`, (b) `pip` cache (`PIP_CACHE_DIR` / `pip config`), and (c) Ollama models (`OLLAMA_MODELS`). Confirm whether `Downloads` or `Documents` goes first.
2. **Database retention & path:** Default SQLite location (`%LOCALAPPDATA%\Offload\offload.db` vs. user-configurable path) and snapshot retention policy (e.g., keep last N scans).
3. **Post-switch `test` stage contract:** How strict should Stage 6 (`test`) be for each recipe class (e.g., env-var readback, target accessibility, dry subprocess `--version` / health check vs. user-confirmed manual launch)?
4. **Future desktop UI technology:** Deferred until CLI and core engine stabilize ([ADR-0002](./adr/0002-core-engine-cli-first.md)).
