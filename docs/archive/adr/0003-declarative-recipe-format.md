# ADR-0003: Declarative Schema-Validated Recipe Format

- **Status:** Proposed
- **Date:** 2026-12-27
- **Related:** [requirements.md](../requirements.md) · [architecture.md](../architecture.md) · [threat-model.md](../threat-model.md) · [recipe-format.md](../recipe-format.md)

## Context

Offload aims to support a growing catalog of Windows applications and folders (e.g., `pip` cache, `OLLAMA_MODELS`, package caches, Windows Known Folders) using each application's supported migration method rather than generic symlinks.

If recipes were implemented as free-form Python scripts, PowerShell snippets, or embedded shell commands, reviewing contributions would be error-prone, supply-chain risk would spike, and an LLM or prompt-injection bug could more easily blur the line between data and code.

## Decision

Define all migration and official-method guidance using a **closed, versioned, declarative recipe format** (TOML proposed in [recipe-format.md](../recipe-format.md); final TOML vs. YAML vs. JSON confirmation tracked as an open question in Milestone 0–4 — TOML has stdlib `tomllib` support in Python 3.12+ with zero extra dependency).

Each recipe is pure data validated against a strict schema specifying:
- Metadata: `id`, `version`, `title`, `risk_label` (one of the 5 exact labels), `kb_doc_slug`.
- Detection rules: known env vars, canonical user-scoped paths, config file hints, and owning process names to check during `preflight`.
- Compatibility constraints: required filesystem capabilities, removable-drive policy, hard-link policy, cloud-placeholder policy.
- Strategy reference: **an identifier naming a built-in, reviewed, typed Python handler** inside `migrator` (e.g., `env_var_update`, `known_folder_redirect`, `config_key_update`; non-mutating guidance uses `risk_label = "remove by the official method"` with no mutating `[move]` step) plus typed scalar parameters.
- Verification contract: declarative checks for Stage 4 (`verify`) and Stage 6 (`test`).
- Rollback metadata descriptor: fields required in `prior_config_json`.

Recipes **must not** contain arbitrary shell commands, PowerShell strings, eval expressions, or executable script paths. Unknown schema keys are rejected (fail-closed). Built-in recipes are bundled with SHA-256 release checksums; loading external/unsigned third-party recipes is disabled by default.

## Alternatives Considered

- **Imperative Python plugin scripts per app:**
  - *Pros:* Maximum flexibility for quirky edge-case apps.
  - *Cons:* Arbitrary code execution surface; drastically higher review burden; defeats declarative safety inspection and static allow-listing.
- **Embedded shell/PowerShell command templates:**
  - *Pros:* Concise for simple CLI apps.
  - *Cons:* Command-injection risks from paths/filenames containing metacharacters or untrusted names (SR-7); hard to journal and roll back deterministically; violates SR-1 spirit.
- **Hardcoding all recipes inside Python source:**
  - *Pros:* Type-checked directly by Python tooling.
  - *Cons:* Mixes policy/data with engine logic; makes community documentation and auditing noisier.

## Consequences

### Positive
- Easy to read, audit, diff, and validate in pull requests without executing code.
- Closes the door on arbitrary command injection inside recipe definitions (mitigates Threat T-11).
- Produces a deterministic, finite allow-list of `recipe_id`s that the optional LLM (`explainer`) can select from (SR-1).
- Forces the protected-path deny-list (SR-3) to run centrally in `migrator` regardless of recipe content.

### Negative / Trade-offs
- Supporting a genuinely novel migration mechanism requires adding and reviewing a new typed Python strategy handler in `migrator`.
- More verbose than a one-line shell snippet for simple apps.

## Safety & License Impact

- **Safety:** Directly enforces **SR-1** (allow-listed recipes, no arbitrary command execution), **SR-3** (deny-list cannot be overridden by data), **SR-4** (non-matching apps stay `unknown`), and **SR-7** (no path interpolation into shell strings).
- **License:** TOML (`tomllib` stdlib) avoids extra dependencies; if YAML is chosen later, use a permissively licensed safe parser (`yaml.safe_load` only, never unsafe loaders).

## Revisit Triggers

- Real-world supported migration methods (evaluated during Milestone 4 recipe authoring) prove too awkward to express via a small catalog of typed strategy handlers.
- TOML vs. YAML contributor ergonomics feedback strongly favors one over the other before the schema hits v1.0.
