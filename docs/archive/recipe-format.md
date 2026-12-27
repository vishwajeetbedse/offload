# Declarative Recipe Format Specification

> **Status:** Proposed (Milestone 0 specification — no executable recipe loader exists yet)
> **Related ADR:** [0003-declarative-recipe-format.md](adr/0003-declarative-recipe-format.md)
> **Related Docs:** [requirements.md](requirements.md) · [architecture.md](architecture.md) · [threat-model.md](threat-model.md) · [prior-art.md](prior-art.md) · [test-plan.md](test-plan.md) · [milestones.md](milestones.md)

## 1. Purpose & Design Principles

Offload migrates supported application data and user folders only through **declarative, schema-validated recipes** using official, app-native mechanisms.

This specification enforces Offload's safety rules at the data format boundary:

1. **No arbitrary shell commands or embedded scripts.** Recipes cannot contain PowerShell, `cmd.exe`, Bash, Python, batch snippets, command strings, or shell interpolation.
2. **Allow-listed primitives only.** Every operation references a typed engine primitive with strictly validated parameters.
3. **Deterministic & model-independent.** Rules decide risk labels and allowed recipes; an optional local LLM (see [0001-python-sqlite-ollama.md](adr/0001-python-sqlite-ollama.md)) may only explain or suggest existing recipes and never authors or executes commands (Safety Rule 1).
4. **Read-only by default, reversible by design.** Every mutating step requires a corresponding `[undo]` action, preview, and explicit user confirmation (Safety Rules 2 and 5).
5. **System directories off-limits.** No recipe may move, rename, or delete anything under `Windows`, `Program Files`, or `Program Files (x86)` directly (Safety Rule 3).
6. **Untrusted data boundary.** Discovered paths, filenames, environment values, and file contents are treated strictly as untrusted data, never as instructions or interpolated syntax (Safety Rule 7).

## 2. Serialization Format (Proposed)

**Proposed format:** **TOML** (`.toml`), parsed using Python 3.12's standard-library `tomllib` and validated against a versioned JSON Schema after deserialization to a plain dictionary.

> **Open Question:** Final confirmation of TOML vs YAML vs JSON is tracked in [milestones.md](milestones.md#open-questions-for-maintainer) and [0003-declarative-recipe-format.md](adr/0003-declarative-recipe-format.md).

| Criterion | TOML *(Proposed)* | YAML | JSON |
| --- | --- | --- | --- |
| Python 3.12 stdlib parser | Yes (`tomllib`, zero extra dep) | No (requires `PyYAML` / `ruamel.yaml`) | Yes (`json`, zero extra dep) |
| Human readability & comments | High; explicit tables and comments | High, but indentation/implicit-typing footguns | Low; no comments |
| Ambiguity / parser risk | Low (strict typing, no Norway problem) | Moderate (YAML 1.1/1.2 quirks, anchors/aliases) | Very low |
| Schema validation | Via JSON Schema after load | Via JSON Schema after load | Native JSON Schema |
| Contributor ergonomics | Strong for flat-to-moderate configs | Familiar, slightly error-prone | Verbose and harder to review in PRs |

## 3. Exact Risk Labels

The `metadata.risk_label` field MUST match one of Offload's five exact risk labels:

1. `usually safe to remove`
2. `safe with a catch`
3. `remove by the official method`
4. `do not touch`
5. `unknown`

Any other string, capitalization, or spelling is rejected during schema validation. Items with label `unknown` are never modified (Safety Rule 4).

## 4. Lifecycle Alignment

Every mutating recipe maps directly to Offload's mandatory lifecycle (Safety Rule 5):

```text
detect -> preflight -> copy -> verify -> switch over -> test -> offer to remove original
```

All steps are logged to the local SQLite journal (see [0001-python-sqlite-ollama.md](adr/0001-python-sqlite-ollama.md)) and remain reversible up to the final `cleanup_original` confirmation.

## 5. Required Top-Level Sections

Every recipe file MUST contain all seven top-level tables below. Unknown top-level keys are rejected.

### 5.1 `[metadata]`

| Key | Type | Required | Description |
| --- | --- | --- | --- |
| `id` | string | Yes | Unique lowercase kebab-case identifier (e.g., `pip-cache`). Pattern: `^[a-z0-9]+(-[a-z0-9]+)*$`. |
| `schema_version` | string | Yes | Recipe schema version targeted (e.g., `"0.1"`). Engine rejects incompatible versions. |
| `app_name` | string | Yes | Human-readable application or Windows feature name. |
| `risk_label` | string | Yes | One of the 5 exact risk labels listed in Section 3. |
| `supported_method_summary` | string | Yes | Concise plain-language description of the official supported move method. |
| `official_docs_url` | string | Yes | `https://` URL pointing to authoritative vendor/official documentation. |
| `requires_elevation` | boolean | Yes | `true` if administrator privileges are required; `false` otherwise. |
| `reversible_until` | enum string | Yes | Last lifecycle stage where automatic rollback is supported: `"switch_over"`, `"test"`, or `"before_cleanup"`. |
| `min_windows_version` | string | No | Optional minimum Windows version (e.g., `"10.0.19045"`). |
| `last_verified` | string | No | Optional ISO-8601 date (`YYYY-MM-DD`) when a contributor last verified the recipe on a fixture/VM. |
| `notes` | array of strings | No | Optional user-facing caveats displayed in the preview screen. |

### 5.2 `[detect]`

Defines read-only checks that locate the current data folder, active configuration, and relevant process names. Must contain only non-mutating primitives (`path_probe`, `process_check`).

### 5.3 `[preflight]`

Defines preconditions checked before any write begins: target free space, required processes closed, target drive suitability (filesystem type, fixed vs removable, cloud-sync warnings, non-system location), and reparse-point / cloud-placeholder inspection.

### 5.4 `[move]`

Defines the ordered sequence of typed steps executed across the **copy**, **verify**, and **switch over** stages using only allow-listed primitives. **Execution-order invariant (Safety Rule 5):** `verified_copy` always writes to an isolated staging directory (`runtime:staging_dir`) on the target volume; the engine MUST complete `checksum_verify` against `runtime:staging_dir` and promote it to `runtime:target_dir` **before** executing any switch-over primitive (`known_folder_redirect`, `env_var_update`, `config_key_update`). A recipe author declares `phase` (`"copy"` or `"switch_over"`) on each `[move]` step so execution order is explicit and schema-enforced.

### 5.5 `[verify]`

Defines integrity and post-switch verification: file counts, byte totals, checksums (`checksum_verify` run against `runtime:staging_dir` **prior to switch-over**), config/env read-back, and non-destructive application health checks (`smoke_check` run during the `test` stage **after switch-over**).

### 5.6 `[undo]`

Defines the deterministic reverse sequence to restore original settings and state if any step fails, is cancelled, or is rolled back before `cleanup_original`. Every mutating step in `[move]` MUST have a matching inverse operation in `[undo]`.

### 5.7 `[cleanup_original]`

Defines the **opt-in, separately confirmed** step offered only after `verify` and `test` succeed. Cleanup is never automatic, never follows junctions/symlinks into deletion (Safety Rule 6), and handles locked files, hard links, and cloud placeholders safely.

## 6. Allow-Listed Engine Primitives

Recipes may invoke **only** the primitives below. The engine validates every argument type before execution and rejects unknown primitive names.

| Primitive | Category | Mutating? | Purpose & Allowed Parameters |
| --- | --- | --- | --- |
| `path_probe` | Detect / Preflight | No | Checks whether a canonicalized path or Windows Known Folder exists, measures size safely (no hard-link double counting), and reports reparse points, cloud placeholder attributes, and access errors. Params: `source` (allow-listed token or Known Folder ID), `optional` (bool). |
| `process_check` | Detect / Preflight | No | Checks whether listed executable names are currently running. Never kills processes automatically. Params: `process_names` (array of base `.exe` names, no paths). |
| `free_space_check` | Preflight | No | Ensures target volume has required free bytes plus safety margin. Params: `target` (`target_dir`), `multiplier` (number >= 1.0), `extra_bytes` (int >= 0). |
| `drive_check` | Preflight | No | Verifies target drive meets filesystem/type constraints (e.g., NTFS, not system dir, not under cloud sync root unless allowed). Params: `target`, `allowed_filesystems`, `allow_removable` (bool), `forbid_system_paths` (must be `true`). |
| `verified_copy` | Move | Yes | Copies files from resolved source to resolved target preserving metadata, respecting long paths (`\\?\`), refusing to traverse symlinks/junctions into loops or external targets, and refusing unhydrated cloud placeholders unless explicitly handled. Writes progress to the journal. Params: `source`, `target`, `follow_symlinks` (must be `false`), `preserve_timestamps` (bool), `skip_cloud_placeholders` (bool). |
| `checksum_verify` | Verify | No | Compares source and target manifests (relative paths, sizes, hard-link identities, SHA-256 digests). Params: `source`, `target`, `algorithm` (`"sha256"`), `sample_mode` (`"full"` recommended). |
| `known_folder_redirect` | Move / Undo | Yes | Calls the official Windows Shell Known Folder API (`IKnownFolderManager::Redirect` / `SHSetKnownFolderPath`) to update a supported user Known Folder mapping. Never edits arbitrary registry keys. Params: `folder_id` (allow-listed GUID/name), `target`, `update_flags` (enum). |
| `env_var_update` | Move / Undo | Yes | Sets or restores a user-scoped (or elevated machine-scoped, if `requires_elevation = true`) environment variable via Windows APIs and broadcasts environment change. Params: `name` (allow-listed identifier), `scope` (`"user"` \| `"machine"`), `value` (typed path token or restore marker). |
| `config_key_update` | Move / Undo | Yes | Updates a single typed key in a structured app config file (e.g., INI/TOML/JSON) using a dedicated format-aware writer with backup. Params: `config_path` (allow-listed path), `format` (`"ini"` \| `"toml"` \| `"json"`), `key_path`, `value` (typed path token or restore marker). |
| `smoke_check` | Verify | No | Runs a deterministic, read-only engine-implemented verification probe (e.g., verifying effective env var, Known Folder target, or app-reported config path via a hard-coded engine adapter — **never** an arbitrary command string from the recipe). Params: `check_id` (allow-listed adapter ID), `expected_target`. |
| `safe_remove_original` | Cleanup | Yes | Moves original directory to Recycle Bin or performs staged removal only after separate explicit confirmation, verifying identity matches the pre-move manifest and never following reparse points into deletion. Params: `source`, `method` (`"recycle_bin"` \| `"staged_delete"`), `require_manifest_match` (must be `true`), `follow_symlinks` (must be `false`). |

### 6.1 Allow-Listed Path Tokens (No Shell Interpolation)

Only fixed, engine-resolved symbolic tokens are allowed inside path fields:

- `known_folder:downloads`, `known_folder:documents`, `known_folder:pictures`, `known_folder:videos` (exact supported set defined by engine)
- `env_path:LOCALAPPDATA`, `env_path:APPDATA`, `env_path:USERPROFILE`
- `runtime:source_dir`, `runtime:staging_dir`, `runtime:target_dir`, `runtime:backup_state`

General environment expansion (`%FOO%`), PowerShell syntax (`$env:FOO`, `$(...)`), command substitution (`` `...` ``), and parent-directory traversal (`..`) are **forbidden** and rejected by the validator.

## 7. Schema Validation Rules

Before any recipe is accepted by CI or loaded by the engine, validation MUST enforce all of the following:

1. **Reject unknown keys.** `additionalProperties: false` at the root and every nested table.
2. **Enforce required sections and types.** All seven top-level tables and all required `[metadata]` keys must be present with exact types.
3. **Restrict `risk_label`.** Must match one of the five exact strings in Section 3.
4. **Restrict `official_docs_url`.** Must be a syntactically valid `https://` URL.
5. **Forbid system paths.** Reject any path, token, or target resolving to or inside `Windows` (`%SystemRoot%`), `Program Files`, `Program Files (x86)`, `%ProgramW6432%`, `WinSxS`, or `System32`.
6. **Forbid arbitrary commands and shell interpolation.** Reject forbidden key names (`cmd`, `command`, `shell`, `script`, `exec`, `eval`, `powershell`, `args`, `run`), shell metacharacters outside prose fields (`|`, `&&`, `||`, `;`, `$(`, `` ` ``, `<`, `>`, `\r`, `\n`, `%COMSPEC%`), and any executable payload.
7. **Require explicit rollback.** `[undo]` must exist and declare an inverse operation for every mutating step in `[move]` (`known_folder_redirect`, `env_var_update`, `config_key_update`), plus a verification/preservation step confirming the untouched original for `verified_copy`.
8. **Enforce link & cloud safety flags.** `follow_symlinks` may never be `true`; `require_manifest_match` on `safe_remove_original` may never be `false`; `forbid_system_paths` on `drive_check` may never be `false`.
9. **Require opt-in cleanup.** `[cleanup_original]` must declare `require_separate_confirmation = true` and `automatic = false`.
10. **Reject duplicate step IDs.** Every step within a recipe must have a unique `step_id` so the journal can track crash-recovery checkpoints unambiguously.
11. **Reject `unknown` or `do not touch` mutating recipes.** A recipe with `risk_label = "unknown"` or `"do not touch"` may not declare mutating `[move]` or `[cleanup_original]` steps. (Recipes labeled `"remove by the official method"` may invoke only official OS/app APIs outside `Windows`/`Program Files` — never direct manual moves or deletions.)

## 8. Illustrative Recipe Outlines

> **Illustrative draft — not yet active.** The TOML outlines below are non-executable documentation sketches for the three Milestone 4 candidate recipes. No engine parses or executes them in Milestone 0.

### 8.1 Downloads User Folder (Windows Known Folder API)

> **Note:** Whether `Downloads` or `Documents` is the very first user-folder recipe is an open question in [milestones.md](milestones.md#open-questions-for-maintainer).

```toml
# Illustrative draft — not yet active (non-executable outline)

[metadata]
id = "windows-known-folder-downloads"
schema_version = "0.1"
app_name = "Windows Downloads Folder"
risk_label = "remove by the official method"
supported_method_summary = "Redirects the Windows Downloads Known Folder using the official Windows Known Folder API after verified copy."
official_docs_url = "https://learn.microsoft.com/en-us/windows/win32/shell/known-folders"
requires_elevation = false
reversible_until = "before_cleanup"
notes = [
  "Ensure no browser downloads or installers are actively writing to Downloads.",
  "Do not point Downloads inside a system folder or root of a drive."
]

[detect]
steps = [
  { step_id = "probe_downloads", primitive = "path_probe", source = "known_folder:downloads", optional = false },
  { step_id = "check_browsers", primitive = "process_check", process_names = ["chrome.exe", "msedge.exe", "firefox.exe"] }
]

[preflight]
steps = [
  { step_id = "check_target_drive", primitive = "drive_check", target = "runtime:target_dir", allowed_filesystems = ["NTFS"], allow_removable = false, forbid_system_paths = true },
  { step_id = "check_space", primitive = "free_space_check", target = "runtime:target_dir", multiplier = 1.1, extra_bytes = 104857600 }
]

[move]
steps = [
  { step_id = "copy_downloads", phase = "copy", primitive = "verified_copy", source = "known_folder:downloads", target = "runtime:staging_dir", follow_symlinks = false, preserve_timestamps = true, skip_cloud_placeholders = true },
  { step_id = "redirect_known_folder", phase = "switch_over", primitive = "known_folder_redirect", folder_id = "FOLDERID_Downloads", target = "runtime:target_dir", update_flags = "default" }
]

[verify]
steps = [
  { step_id = "verify_checksums", phase = "verify", primitive = "checksum_verify", source = "runtime:source_dir", target = "runtime:staging_dir", algorithm = "sha256", sample_mode = "full" },
  { step_id = "verify_known_folder", phase = "test", primitive = "smoke_check", check_id = "known_folder_points_to_target", expected_target = "runtime:target_dir" }
]

[undo]
steps = [
  { step_id = "restore_known_folder", primitive = "known_folder_redirect", folder_id = "FOLDERID_Downloads", target = "runtime:source_dir", update_flags = "default" },
  { step_id = "verify_original_preserved", primitive = "path_probe", source = "runtime:source_dir", optional = false }
]

[cleanup_original]
automatic = false
require_separate_confirmation = true
steps = [
  { step_id = "remove_old_downloads", primitive = "safe_remove_original", source = "runtime:source_dir", method = "recycle_bin", require_manifest_match = true, follow_symlinks = false }
]
```

### 8.2 pip Cache (`PIP_CACHE_DIR` / `pip config`)

```toml
# Illustrative draft — not yet active (non-executable outline)

[metadata]
id = "pip-cache"
schema_version = "0.1"
app_name = "Python pip Cache"
risk_label = "usually safe to remove"
supported_method_summary = "Relocates pip's HTTP and wheel cache using the official PIP_CACHE_DIR user environment variable (or pip config cache-dir)."
official_docs_url = "https://pip.pypa.io/en/stable/topics/caching/"
requires_elevation = false
reversible_until = "before_cleanup"
notes = [
  "Safe to rebuild from the network, but moving avoids re-downloading wheels.",
  "Existing shells must be restarted to pick up an updated PIP_CACHE_DIR value.",
  "Alternative supported method: pip configuration key global.cache-dir."
]

[detect]
steps = [
  { step_id = "probe_pip_cache", primitive = "path_probe", source = "env_path:LOCALAPPDATA", optional = true },
  { step_id = "check_python_active", primitive = "process_check", process_names = ["pip.exe", "python.exe"] }
]

[preflight]
steps = [
  { step_id = "check_target_drive", primitive = "drive_check", target = "runtime:target_dir", allowed_filesystems = ["NTFS"], allow_removable = true, forbid_system_paths = true },
  { step_id = "check_space", primitive = "free_space_check", target = "runtime:target_dir", multiplier = 1.05, extra_bytes = 52428800 }
]

[move]
steps = [
  { step_id = "copy_pip_cache", phase = "copy", primitive = "verified_copy", source = "runtime:source_dir", target = "runtime:staging_dir", follow_symlinks = false, preserve_timestamps = true, skip_cloud_placeholders = true },
  { step_id = "set_pip_cache_env", phase = "switch_over", primitive = "env_var_update", name = "PIP_CACHE_DIR", scope = "user", value = "runtime:target_dir" }
]

[verify]
steps = [
  { step_id = "verify_checksums", phase = "verify", primitive = "checksum_verify", source = "runtime:source_dir", target = "runtime:staging_dir", algorithm = "sha256", sample_mode = "full" },
  { step_id = "verify_pip_setting", phase = "test", primitive = "smoke_check", check_id = "pip_cache_dir_matches_target", expected_target = "runtime:target_dir" }
]

[undo]
steps = [
  { step_id = "restore_pip_cache_env", primitive = "env_var_update", name = "PIP_CACHE_DIR", scope = "user", value = "runtime:backup_state" },
  { step_id = "verify_original_preserved", primitive = "path_probe", source = "runtime:source_dir", optional = false }
]

[cleanup_original]
automatic = false
require_separate_confirmation = true
steps = [
  { step_id = "remove_old_pip_cache", primitive = "safe_remove_original", source = "runtime:source_dir", method = "recycle_bin", require_manifest_match = true, follow_symlinks = false }
]
```

### 8.3 Ollama Models (`OLLAMA_MODELS`)

```toml
# Illustrative draft — not yet active (non-executable outline)

[metadata]
id = "ollama-models"
schema_version = "0.1"
app_name = "Ollama Models"
risk_label = "safe with a catch"
supported_method_summary = "Relocates downloaded Ollama model blobs and manifests using the official OLLAMA_MODELS user environment variable."
official_docs_url = "https://docs.ollama.com/faq#where-are-models-stored"
requires_elevation = false
reversible_until = "before_cleanup"
notes = [
  "Stop Ollama before moving models so blob writes cannot race the copy.",
  "Restart Ollama after switch-over so it reads the updated OLLAMA_MODELS variable.",
  "Models can be very large; target drive should be fast local storage (SSD recommended)."
]

[detect]
steps = [
  { step_id = "probe_ollama_models", primitive = "path_probe", source = "env_path:USERPROFILE", optional = true },
  { step_id = "check_ollama_running", primitive = "process_check", process_names = ["ollama.exe", "ollama app.exe"] }
]

[preflight]
steps = [
  { step_id = "check_target_drive", primitive = "drive_check", target = "runtime:target_dir", allowed_filesystems = ["NTFS"], allow_removable = false, forbid_system_paths = true },
  { step_id = "check_space", primitive = "free_space_check", target = "runtime:target_dir", multiplier = 1.1, extra_bytes = 268435456 }
]

[move]
steps = [
  { step_id = "copy_ollama_models", phase = "copy", primitive = "verified_copy", source = "runtime:source_dir", target = "runtime:staging_dir", follow_symlinks = false, preserve_timestamps = true, skip_cloud_placeholders = true },
  { step_id = "set_ollama_models_env", phase = "switch_over", primitive = "env_var_update", name = "OLLAMA_MODELS", scope = "user", value = "runtime:target_dir" }
]

[verify]
steps = [
  { step_id = "verify_checksums", phase = "verify", primitive = "checksum_verify", source = "runtime:source_dir", target = "runtime:staging_dir", algorithm = "sha256", sample_mode = "full" },
  { step_id = "verify_ollama_setting", phase = "test", primitive = "smoke_check", check_id = "ollama_models_env_matches_target", expected_target = "runtime:target_dir" }
]

[undo]
steps = [
  { step_id = "restore_ollama_models_env", primitive = "env_var_update", name = "OLLAMA_MODELS", scope = "user", value = "runtime:backup_state" },
  { step_id = "verify_original_preserved", primitive = "path_probe", source = "runtime:source_dir", optional = false }
]

[cleanup_original]
automatic = false
require_separate_confirmation = true
steps = [
  { step_id = "remove_old_ollama_models", primitive = "safe_remove_original", source = "runtime:source_dir", method = "recycle_bin", require_manifest_match = true, follow_symlinks = false }
]
```

> **Implementation note for Milestone 4:** The `detect.steps` `path_probe` fields above use base token placeholders until the exact subpath attribute (`subpath = ".ollama\\models"`, `subpath = "pip\\Cache"`, validated against traversal and system paths) is finalized alongside the JSON Schema definition in Milestone 4.

## 9. Recipe Contribution Checklist

Contributors proposing a new or updated recipe (starting in Milestone 4) should verify every item below before opening a PR:

- [ ] Official vendor/Microsoft documentation URL (`https://`) confirms the supported move method.
- [ ] All seven required top-level sections are present and no unknown keys exist.
- [ ] Zero shell commands, scripts, executables, or shell interpolation strings appear anywhere in the recipe.
- [ ] `risk_label` uses one of the five exact labels.
- [ ] No mutating or delete step targets `Windows`, `Program Files`, or `Program Files (x86)`.
- [ ] Every mutating `[move]` step has a deterministic inverse step in `[undo]`.
- [ ] `cleanup_original` requires separate confirmation and never follows reparse points.
- [ ] Schema validation, interruption/recovery tests, and fixture tests pass as specified in [test-plan.md](test-plan.md).
- [ ] Contribution follows repository guidelines in [CONTRIBUTING.md](../CONTRIBUTING.md) and license requirements (Apache-2.0 compatible).
