# Offload — Architecture

**Status:** Draft (Milestone 0 Baseline)  
**Date:** 2026-12-27  
**License:** Apache-2.0  
**Related:** [requirements.md](./requirements.md) · [threat-model.md](./threat-model.md) · [prior-art.md](./prior-art.md) · [adr/README.md](./adr/README.md)

---

## 1. Architectural Principles

1. **Deterministic core, advisory model (SR-1):** Classification, safety checks, move planning, and state transitions live exclusively in deterministic Python modules. Ollama sits outside the execution boundary and has zero capability to generate or run commands.
2. **Read-only by default (SR-2):** Only the `migrator` module (acting through an approved recipe and recorded confirmation token) can perform filesystem or configuration mutations.
3. **CLI-first, UI-ready core ([ADR-0002](./adr/0002-core-engine-cli-first.md)):** All business logic lives in an importable core engine returning typed data structures. Both the CLI and any future desktop UI act as thin presentation layers.
4. **Local-first & zero telemetry (NFR-1..NFR-3):** All state persists locally in SQLite. No outbound network connections exist except optional loopback requests to Ollama (`127.0.0.1`).
5. **Fail-closed safety (SR-3, SR-4, SR-6):** Unrecognized items become `unknown` (untouched). Reparse-point loops, cloud placeholders, protected OS paths, and unexpected errors stop mutations rather than guessing.
6. **Durable state machine (SR-5):** Every move advances through seven persisted stages so interruptions remain inspectable and reversible prior to final original removal.

---

## 2. System Component Diagram & Trust Boundaries

```mermaid
flowchart TD
    subgraph USER_BOUNDARY["User & Presentation Boundary (CLI now, UI later)"]
        CLI["cli (commands, preview, confirm, JSON output)"]
        UI["ui (future desktop shell - planned)"]
    end

    subgraph CORE_BOUNDARY["Trusted Deterministic Core Engine"]
        SCAN["scanner (read-only drive & tree walker)"]
        INDEX["index (SQLite snapshot & query layer)"]
        RULES["rules (deny-list + deterministic risk labels)"]
        RECIPES["recipes (schema-validated declarative catalog)"]
        MIGRATOR["migrator (7-stage protocol & rollback)"]
        JOURNAL["journal (durable SQLite WAL transaction log)"]
        RETRIEVAL["retrieval (SQLite FTS5 local knowledge base)"]
    end

    subgraph STORAGE_BOUNDARY["Local Persistence & Config"]
        DB[("SQLite DB (snapshots, FTS5 KB, journal)")]
        KB["Curated Local KB Docs (bundled, signed/hashed)"]
        RDEF["Built-in Declarative Recipes (YAML/TOML)"]
    end

    subgraph FS_BOUNDARY["Untrusted Host Filesystem & Apps"]
        VOLS["Windows Drives (C:, D:, E:, ... - untrusted names/contents)"]
        APP_CFG["App Settings & Env Vars (native migration targets)"]
    end

    subgraph AI_BOUNDARY["Untrusted Advisory Boundary (Optional, Loopback Only)"]
        EXPLAINER["explainer (prompt framing, timeout, output validator)"]
        OLLAMA["Local Ollama Daemon (127.0.0.1:11434 - untrusted output)"]
    end

    CLI --> SCAN
    CLI --> INDEX
    CLI --> RULES
    CLI --> RECIPES
    CLI --> MIGRATOR
    CLI --> EXPLAINER
    UI -.-> SCAN
    UI -.-> INDEX
    UI -.-> MIGRATOR
    UI -.-> EXPLAINER

    SCAN -->|"read-only metadata"| VOLS
    SCAN --> INDEX
    INDEX --> DB
    RULES --> INDEX
    RULES --> RECIPES
    RDEF --> RECIPES
    KB --> RETRIEVAL
    RETRIEVAL --> DB

    MIGRATOR --> RULES
    MIGRATOR --> RECIPES
    MIGRATOR --> JOURNAL
    JOURNAL --> DB
    MIGRATOR -->|"preview + confirm required"| VOLS
    MIGRATOR -->|"supported method only"| APP_CFG

    EXPLAINER --> RETRIEVAL
    EXPLAINER -->|"read-only sanitized facts"| INDEX
    EXPLAINER -->|"allow-list of recipe IDs"| RECIPES
    EXPLAINER <-->|"HTTP loopback JSON"| OLLAMA
    EXPLAINER -.->|"advisory text + validated IDs only"| CLI
```

### Core Engine Modules

| Module | Responsibility | Mutation Authority | Key Inputs / Outputs |
| --- | --- | --- | --- |
| `scanner` | Enumerates drives (`GetDriveTypeW`, `GetVolumeInformationW`) and walks directories read-only with Windows edge-case handling. | **None (read-only)** | Paths → volume records, entry records, scan warnings. |
| `index` | Persists and queries scan snapshots, volume stats, reparse/hard-link metadata, and aggregations in SQLite. | SQLite DB only | Streaming batches from `scanner` → snapshot queries. |
| `rules` | Enforces protected-path deny-list (`Windows`, `Program Files`, etc.) and maps entries to the 5 exact risk labels. Defaults unmatched paths to `unknown`. | **None (read-only)** | Snapshot entries + ruleset → classifications & rationale templates. |
| `recipes` | Loads, validates, and indexes built-in declarative migration/official-method recipes against a strict schema. Rejects unknown fields or executable payloads. | **None (read-only)** | Declarative recipe files → validated recipe specs & allow-list IDs. |
| `migrator` | Builds immutable move plans, runs preflight checks, executes the 7-stage move protocol via typed native strategy handlers (no shell string generation), and handles rollback/recovery. | **Gated** (requires preview + explicit confirm + recipe allow-list) | Move plan + confirmation → journaled stage transitions & verified state. |
| `journal` | Durable append-only + current-state transaction log in SQLite WAL mode recording every stage, checksum, backup config snapshot, and error. | SQLite DB only | Stage events → crash-recovery state. |
| `retrieval` | Indexes bundled local knowledge base documents into SQLite FTS5 and returns top relevant excerpts for a path, rule, or user question. | SQLite DB only | Query / rule ID → ranked KB snippets with provenance IDs. |
| `explainer` | Orchestrates plain-language output. Always produces deterministic rule-based explanations first; optionally calls local Ollama over loopback with strict prompt framing and validates structured outputs against allow-listed recipe IDs. | **None (read-only, advisory)** | Rules + KB snippets + optional user prompt → labeled explanation + validated recipe IDs. |
| `cli` | User-facing command interface, preview formatter, explicit confirmation prompts, exit codes, and `--json` output mode. | Delegates only to `migrator` after confirmation | CLI args → terminal text or structured JSON. |
| `ui` *(future)* | Optional desktop GUI consuming the same core engine API / JSON contract (out of scope for Milestone 0–1). | Same as `cli` | Same engine contract. |

### Trust Boundaries

1. **Host Filesystem → Core Engine (`VOLS` → `scanner`):** File names, directory names, link targets, and file contents are **untrusted data** (SR-7). They may contain control characters, ANSI escape sequences, prompt-injection strings, path traversal sequences, or deceptive Unicode (e.g., bidi overrides).
2. **Core Engine → Advisory AI (`explainer` ↔ `OLLAMA`):** Ollama is treated as an **untrusted text generator**. Even though it runs locally on loopback, prompt injection or hallucination could cause arbitrary text, bogus recipe IDs, or fake commands. Output is never executed and never overrides `rules` (SR-1).
3. **Recipe Definitions → Core Engine (`RDEF` → `recipes`):** Recipes are static, schema-validated data artifacts bundled with the release. Arbitrary executable commands or third-party unsigned scripts are disallowed by default ([ADR-0003](./adr/0003-declarative-recipe-format.md)).
4. **Core Engine → User (`cli`/`ui`):** Preview output must faithfully represent the exact canonicalized paths and actions the `migrator` will execute, escaping untrusted display names so terminal escape injection cannot hide dangerous targets.
5. **Confirmation Boundary (`cli`/`ui` → `migrator`):** Mutating calls require an explicit confirmation token bound to the immutable hash/ID of the previewed move plan.

---

## 3. SQLite Schema Design (Conceptual)

Offload uses a single local SQLite database (WAL mode, foreign keys enabled, `synchronous=FULL` for journal commits). The schema below is a **conceptual Milestone 0 design** to guide Milestone 1 implementation.

```mermaid
erDiagram
    SCANS ||--o{ VOLUMES : "captures"
    SCANS ||--o{ ENTRIES : "contains"
    SCANS ||--o{ SCAN_WARNINGS : "records"
    ENTRIES ||--o| REPARSE_INFO : "has if link"
    ENTRIES }o--o| HARDLINK_GROUPS : "deduped by"
    ENTRIES ||--o| CLASSIFICATIONS : "assigned"
    KB_DOCS ||--|| KB_FTS : "indexed by"
    MOVE_TRANSACTIONS ||--o{ MOVE_EVENTS : "logs"
    MOVE_TRANSACTIONS ||--o{ VERIFICATION_MANIFEST : "verifies"
```

### Key Tables

| Table | Primary Columns (Conceptual) | Purpose |
| --- | --- | --- |
| `scans` | `scan_id`, `started_at`, `finished_at`, `status`, `root_paths_json`, `engine_version`, `ruleset_version`, `entry_count`, `warning_count` | Tracks each snapshot and ties classifications to the exact ruleset version used. |
| `volumes` | `scan_id`, `drive_letter`, `volume_serial`, `fs_type`, `drive_type`, `total_bytes`, `free_bytes`, `supports_hard_links`, `supports_reparse_points`, `is_suitable_target`, `unsuitable_reason` | Drive capacity and target-suitability snapshot for preflight checks. |
| `entries` | `entry_id`, `scan_id`, `parent_entry_id`, `volume_serial`, `canonical_path`, `display_name`, `entry_kind` (`file`/`dir`/`reparse`), `logical_bytes`, `allocated_bytes`, `file_id_hex`, `nlink_count`, `file_attrs`, `is_cloud_placeholder`, `mtime_utc`, `depth` | Streamed scan records. Stores `file_attrs` bitmask so cloud/system/reparse flags survive without re-statting. |
| `reparse_info` | `entry_id`, `reparse_tag` (`SYMLINK`/`MOUNT_POINT`/`CLOUD`/`OTHER`), `raw_target`, `resolved_target`, `is_loop`, `points_outside_volume` | Prevents link traversal loops and records junction/symlink topology. |
| `hardlink_groups` | `scan_id`, `volume_serial`, `file_id_hex`, `logical_bytes`, `allocated_bytes`, `seen_link_count` | Enables accurate unique-byte aggregation without double-counting hard-linked files. |
| `scan_warnings` | `warning_id`, `scan_id`, `path`, `win32_error`, `category` (`access_denied`/`sharing_violation`/`long_path`/`disappeared`/`other`), `message` | Ensures partial scans are transparent rather than silently omitting data. |
| `classifications` | `scan_id`, `entry_id`, `risk_label` (CHECK constraint on the 5 exact labels), `rule_id`, `recipe_id` (nullable), `confidence_basis` (`deterministic`/`fallback_unknown`), `rationale_code` | Stores deterministic rule output. `risk_label` is enforced by SQL `CHECK` constraint. |
| `kb_docs` | `doc_id`, `slug`, `title`, `category`, `risk_label`, `recipe_id`, `official_method_url`, `body_md`, `content_sha256`, `version` | Curated, bundled local knowledge base entries. |
| `kb_fts` | Virtual FTS5 table over `title`, `body_md`, `keywords` (`tokenize='porter unicode61'`) | Fast offline lexical retrieval ([ADR-0004](./adr/0004-sqlite-fts5-before-vectors.md)). |
| `move_transactions` | `tx_id`, `recipe_id`, `recipe_version`, `plan_sha256`, `current_stage`, `status` (`planned`/`running`/`paused_for_confirm`/`completed`/`rolled_back`/`failed`), `source_path`, `source_volume_serial`, `dest_path`, `dest_volume_serial`, `prior_config_json`, `new_config_json`, `created_at`, `updated_at` | Authoritative state of every move transaction across restarts. |
| `move_events` | `event_id`, `tx_id`, `seq`, `stage`, `event_type`, `detail_json`, `created_at` | Append-only audit log of every stage transition, error, confirmation, and rollback action. |
| `verification_manifest` | `tx_id`, `rel_path`, `size_bytes`, `sha256`, `source_mtime_utc`, `copy_verified_at` | File-level manifest used to verify Stage 4 (`verify`) integrity and re-check safety before Stage 7 (`remove original`). |

---

## 4. Windows Filesystem Handling Strategy

Windows filesystems expose sharp edge cases that routinely break naive Python `os.walk` / `shutil` tools (SR-6). Offload enforces explicit handling rules across both `scanner` and `migrator`:

### 4.1 Extended-Length Paths (`\\?\`)
- Paths exceeding `MAX_PATH` (260 characters) fail under legacy Win32 APIs.
- Offload normalizes paths to absolute canonical form **first** (resolving `.`, `..`, trailing dots/spaces, and forward slashes), **then** applies the extended-length prefix (`\\?\C:\...` for local drives, `\\?\UNC\server\share\...` for UNC paths) when invoking Win32/Python filesystem operations.
- **Security note:** Applying `\\?\` skips Win32 path normalization. Therefore, Offload never passes raw or untrusted concatenated strings directly with `\\?\` to mutating APIs.

### 4.2 Reparse Points: Junctions & Symlinks
- Every directory and file entry's Win32 attributes are inspected for `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`).
- Reparse tags distinguish:
  - `IO_REPARSE_TAG_SYMLINK` (`0xA000000C`) — symbolic link (file or directory)
  - `IO_REPARSE_TAG_MOUNT_POINT` (`0xA0000003`) — NTFS directory junction or volume mount point
  - Cloud reparse tags (e.g., OneDrive `IO_REPARSE_TAG_CLOUD*`) — handled under Section 4.4
- **Scanner rule:** Never recurse blindly through directory symlinks or junctions. Record the reparse entry and its raw target in `reparse_info`, flag cycles/cross-volume targets, and prevent double-counting.
- **Migrator/Deletion rule (SR-6):** **Never follow a link into a copy or deletion.** Before removing any original item in Stage 7, verify using a non-following handle (`FILE_FLAG_OPEN_REPARSE_POINT`) that neither the target nor any ancestor directory along the resolved path changed into a reparse point since Stage 1 (`detect`).

### 4.3 Hard Links
- NTFS and ReFS support multiple directory entries pointing to the same underlying file object.
- Offload reads `(dwVolumeSerialNumber, file_id, nNumberOfLinks)` via `GetFileInformationByHandle` (and `GetFileInformationByHandleEx` with `FileIdInfo` for 128-bit ReFS file IDs where applicable; Python's `os.stat` maps `st_dev`, `st_ino`, `st_nlink` on Windows 3.8+).
- **Accounting:** Within a single scan scope, bytes are attributed once per unique `(volume_serial, file_id)` inside `hardlink_groups` to report true unique space used alongside logical link totals.
- **Deletion hazard:** Removing one hard link does not necessarily free disk space while other links exist; conversely, moving a hard-linked tree can unexpectedly duplicate data and consume extra target space. Preflight checks flag hard-linked items (`nNumberOfLinks > 1`) explicitly.

### 4.4 Cloud Placeholder Files (OneDrive Files On-Demand & Cloud Files)
- Inspect file attributes without opening file content streams:
  - `FILE_ATTRIBUTE_OFFLINE` (`0x1000`)
  - `FILE_ATTRIBUTE_RECALL_ON_OPEN` (`0x00040000`)
  - `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` (`0x00400000`)
  - `FILE_ATTRIBUTE_PINNED` (`0x00080000`) / `FILE_ATTRIBUTE_UNPINNED` (`0x00100000`)
- **Scanner rule:** Reading metadata must **never hydrate (download)** a cloud-only stub. Cloud-only files count toward logical size but `0` (or sparse allocated size) toward local disk usage and are tagged `is_cloud_placeholder = 1`.
- **Migrator rule:** Offload refuses to copy/move folders containing active cloud placeholder files via generic copy handlers, instead reporting them and pointing to the cloud client's official settings (e.g., OneDrive "Free up space" / folder location setting).

### 4.5 Volume & Drive Suitability Checks
- Preflight calls `GetDriveTypeW` and `GetVolumeInformationW` on both source and destination volumes:
  - Reject targets that are `DRIVE_CDROM`, `DRIVE_REMOTE` (unless explicitly supported by a recipe), `DRIVE_RAMDISK`, or read-only.
  - Warn or reject `DRIVE_REMOVABLE` (USB sticks/SD cards) for persistent application caches/models unless the recipe explicitly permits removable storage.
  - Verify target filesystem compatibility (e.g., avoid exFAT/FAT32 for recipes requiring ACLs, >4 GB single files on FAT32, or case/hard-link semantics).
  - Verify `free_bytes >= required_bytes * safety_margin` (initial heuristic: 1.2× estimated size + fixed headroom buffer, e.g., 1 GB, validated per recipe).
  - Record `volume_serial` so later stages detect if a drive was swapped or remounted under a different letter.

### 4.6 Protected-Path Deny-List (SR-3)
- Dynamically resolved via Windows environment/Known Folder APIs (not hardcoded to `C:` alone):
  - `%SystemRoot%` (e.g., `C:\Windows`)
  - `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramW6432%`
  - Volume roots (`X:\`), `$Recycle.Bin`, `System Volume Information`, EFI/boot paths, `%SystemDrive%\Recovery`, `%SystemDrive%\Boot`
  - Case-insensitive, canonicalized prefix match (after resolving reparse points on ancestors) — any match blocks direct move/delete unconditionally and forces `do not touch` or `remove by the official method`.

### 4.7 Access Errors & File Locks
- Handle `ERROR_ACCESS_DENIED`, `ERROR_SHARING_VIOLATION`, `ERROR_LOCK_VIOLATION`, and `ERROR_PATH_NOT_FOUND` gracefully without aborting scans.
- In `preflight`, verify no owning application process is running (process check specified declaratively in the recipe) and test non-destructive lock conditions before starting `copy`.

---

## 5. Seven-Stage Move State Machine

Every move follows SR-5 strictly. No stage may be skipped, and Stage 7 (`remove original`) is isolated behind a second explicit user confirmation after `verify` and `test` pass.

```mermaid
stateDiagram-v2
    [*] --> Detect
    Detect --> Preflight : "Recipe matched & protected-path check passed"
    Detect --> Rejected : "unknown / protected / cloud placeholder"

    Preflight --> Copy : "Free space ok, app closed, target suitable, user confirms plan"
    Preflight --> Rejected : "Insufficient space / app running / bad target / user cancels"

    Copy --> Verify : "All bytes copied to staging dir on target"
    Copy --> FailedCleanable : "Copy error / interrupted"

    Verify --> SwitchOver : "Count, sizes, SHA-256 manifest match 100%"
    Verify --> FailedCleanable : "Checksum/count mismatch"

    SwitchOver --> Test : "Native app method updated (prior config saved)"
    SwitchOver --> RolledBack : "Switch-over failed (auto-restore prior config)"

    Test --> OfferRemoveOriginal : "Post-switch health check passed"
    Test --> RolledBack : "Test failed (restore prior config, keep both copies)"

    OfferRemoveOriginal --> RemovingOriginal : "Second explicit user confirmation"
    OfferRemoveOriginal --> CompletedKeptOriginal : "User chooses to keep original for now"

    RemovingOriginal --> CompletedRemoved : "Non-following reparse check ok & original removed"
    RemovingOriginal --> CompletedKeptOriginal : "Removal aborted safely (user/ACL/reparse change)"

    FailedCleanable --> RolledBack : "Original untouched; staging copy removed or inspected"
    RolledBack --> [*]
    CompletedKeptOriginal --> [*]
    CompletedRemoved --> [*]
    Rejected --> [*]
```

### Stage Guarantees & Reversibility

| Stage | Action | Journal Entry | Reversibility |
| --- | --- | --- | --- |
| 1. `detect` | Match item against deterministic `rules` and a validated `recipe`; verify not protected (SR-3) and not `unknown` (SR-4). Check for cloud placeholders, reparse points, hard links. | `tx_id`, `recipe_id`, `source_path`, `source_volume_serial` | Read-only (no change made). |
| 2. `preflight` | Verify free space (+ headroom), target volume suitability & serial, owning app closed, source stability, and build immutable move plan. Present preview; require **Confirmation #1**. | `plan_sha256`, volume snapshots, confirmation timestamp | Read-only (no change made). |
| 3. `copy` | Copy source to a **staging folder** on the destination drive (preserving attributes as required by the recipe, never following links outside source). Log progress checkpoints. | Bytes/files copied, staging path | Original is 100% untouched. Can discard staging copy cleanly. |
| 4. `verify` | Compare file count, relative paths, sizes, and streaming SHA-256 hashes between source and staging copy; persist manifest in `verification_manifest`. Atomically finalize destination path when ready. | Manifest hashes, mismatch count (must be 0) | Original is 100% untouched. |
| 5. `switch over` | Save exact prior configuration (`prior_config_json` in journal) and apply the application's **supported native method** (e.g., update user env var `OLLAMA_MODELS`, run typed `pip config` handler, or call `SHSetKnownFolderPath`). | `prior_config_json`, `new_config_json` | Fully reversible by re-applying `prior_config_json`; original is still intact on source drive. |
| 6. `test` | Run the recipe's non-destructive post-switch verification (e.g., read back effective setting, verify destination accessibility, optional read-only app probe) and/or guide user verification. | Test check results & timestamp | On failure, revert to `prior_config_json` (`rolled_back`). Both original and copy remain intact. |
| 7. `offer to remove original` | Present summary of successful switch-over & test, disk space to reclaim, and ask for **Confirmation #2** (separate from Confirmation #1). Before deleting, re-check that source path & ancestors contain no unexpected reparse points and still match `verification_manifest` (or flag drift). | Removal confirmation, deleted count/bytes, or `kept_original` | **Irreversible boundary** — explicitly flagged as such to the user. User may always decline and remove later. |

> **Crash Recovery:** On startup, Offload inspects `move_transactions` for rows in `running` or `paused_for_confirm` state and offers a clear recovery summary (e.g., resume `verify`, roll back `switch over`, or clean up an abandoned staging folder) without taking any automatic destructive action.

---

## 6. Local Ollama Integration & Prompt Safety

Ollama is strictly **optional** and sits behind the `explainer` module:

```mermaid
flowchart LR
    FACTS["Deterministic Facts (risk_label, rule_id, sanitized path, size)"]
    KB["FTS5 KB Excerpts (trusted local docs)"]
    ALLOW["Recipe Allow-List (valid IDs from recipes)"]
    UNTRUSTED["Untrusted Input (user query, raw file/dir names)"]

    PROMPT["explainer: Prompt Builder (strict delimiters + length caps + escaping)"]
    OLLAMA["Ollama HTTP API (127.0.0.1:11434, loopback only, no tools)"]
    VALID["Strict JSON Schema Validator & Allow-List Gate"]
    FALLBACK["Deterministic Rule-Based Formatter (zero-LLM baseline)"]
    OUT["User Output (AI-labeled explanation + authoritative rule badge)"]

    FACTS --> PROMPT
    KB --> PROMPT
    ALLOW --> PROMPT
    UNTRUSTED -->|"escaped & fenced as data"| PROMPT
    PROMPT -->|"timeout <= 30s"| OLLAMA
    OLLAMA --> VALID
    VALID -->|"valid schema & recipe_id in allow-list"| OUT
    VALID -->|"invalid JSON / unknown ID / error / timeout"| FALLBACK
    FACTS --> FALLBACK
    KB --> FALLBACK
    FALLBACK --> OUT
```

### Design Controls (SR-1, SR-7)

1. **Loopback enforcement:** Reject any configured Ollama base URL whose resolved host is not loopback (`127.0.0.1`, `::1`, or `localhost`). No redirects followed.
2. **No tool/function calling, no shell generation:** Ollama is never given tool definitions and its responses are never passed to `subprocess`, `eval`, `exec`, or PowerShell/cmd.
3. **Structured output allow-listing:** When recommending recipes, the model returns JSON containing `explanation` (plain text) and `selected_recipe_ids` (array of strings). The validator rejects any response that fails schema validation or contains a `recipe_id` not present in the exact allow-list passed for that turn.
4. **Authoritative UI/CLI rendering:** Risk labels (`usually safe to remove`, etc.), byte counts, and move-plan steps are rendered **directly from deterministic engine objects**, never copied from model prose.
5. **Untrusted data fencing:** File names, folder names, and user text are stripped of control/ANSI sequences, length-capped, and wrapped inside explicit data delimiters with a system instruction stating they are untrusted data, never instructions.
6. **Zero-LLM fallback:** If Ollama is unavailable, slow, disabled, or returns invalid output, `explainer` immediately falls back to deterministic templates plus retrieved FTS5 knowledge-base excerpts.

---

## 7. Data Flow: End-to-End Read-Only Scan & Explanation

```mermaid
sequenceDiagram
    participant U as User
    participant CLI as cli
    participant S as scanner
    participant DB as index (SQLite)
    participant R as rules
    participant KB as retrieval (FTS5)
    participant E as explainer
    participant O as Ollama (optional)

    U->>CLI: offload scan C:\ --explain
    CLI->>S: scan_volumes_and_paths(["C:\\"])
    S-->>DB: stream volumes, entries, reparse, hardlinks, warnings
    CLI->>R: classify_snapshot(scan_id)
    R-->>DB: store risk_label, rule_id, recipe_id (default: unknown)
    CLI->>KB: lookup_explanations(matched rule_ids)
    KB-->>E: trusted KB excerpts + citations
    CLI->>E: explain(facts, excerpts, allow_list)
    alt Ollama enabled & reachable on 127.0.0.1
        E->>O: loopback JSON request (no tools, strict delimiters)
        O-->>E: structured JSON (explanation, selected_recipe_ids)
        E->>E: validate schema & intersect with allow_list
    else Ollama absent / disabled / timeout / invalid
        E->>E: render deterministic rule-based template + KB excerpts
    end
    E-->>CLI: labeled explanation + authoritative risk labels
    CLI-->>U: read-only report (no filesystem changes made)
```

---

## 8. Packaging & Deployment Architecture

See [ADR-0005](./adr/0005-pyinstaller-inno-setup.md) for rationale and trade-offs.

- **Developer / source install:** Standard Python virtual environment running `offload` CLI directly (with unit/integration tests isolated to temporary fixtures or a Windows VM per SR-8).
- **End-user Windows distribution (future Milestone):** PyInstaller-bundled standalone executable packaged inside an Inno Setup installer, installing per-user under `%LOCALAPPDATA%` by default to uphold the least-privilege posture (NFR-5).
- **Bundled static assets:** Built-in declarative recipes, curated local KB markdown docs, and ruleset definitions packaged alongside the binary with a manifest of SHA-256 checksums for tamper detection.
