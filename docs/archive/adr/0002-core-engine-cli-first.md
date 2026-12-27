# ADR-0002: Decoupled Core Engine with CLI-First Interface

- **Status:** Proposed
- **Date:** 2026-12-27
- **Related:** [requirements.md](../requirements.md) · [architecture.md](../architecture.md)

## Context

Disk cleanup and relocation tools often start as GUI apps where filesystem traversal, classification rules, move logic, and UI dialogs are tightly intertwined. That makes automated testing difficult, obscures what actually changes on disk, and increases the risk of accidental mutations during development.

Offload must prioritize correctness, auditability, fixture-based testing (SR-8), and strict preview/confirm workflows (SR-2) before investing in desktop UI polish.

## Decision

Build Offload as a **headless, modular core engine** (`scanner`, `index`, `rules`, `recipes`, `migrator`, `journal`, `retrieval`, `explainer`) with a **CLI as the first-class primary interface** supporting both plain-language terminal output and stable structured JSON output (`--json`).

Any future desktop GUI (e.g., WinUI, Tauri, Qt, or webview wrapper) must act strictly as a thin presentation client consuming the core engine's typed API or JSON contract—never re-implementing classification, safety checks, or move execution.

## Alternatives Considered

- **GUI-first desktop application:**
  - *Pros:* More approachable for non-technical Windows users right away.
  - *Cons:* Slower iteration on core safety invariants, harder headless testing in temporary fixtures/VMs, higher risk of mixing UI state with transaction state.
- **Monolithic single-file CLI script:**
  - *Pros:* Fast initial prototype.
  - *Cons:* Hard to enforce trust boundaries (SR-1, SR-2, SR-7) or expose a clean API to a future UI without a full rewrite.

## Consequences

### Positive
- Every core safety guarantee (deny-list, 7-stage protocol, prompt-injection fencing, reparse handling) is directly testable via automated CLI/engine tests in isolated fixture directories (SR-8).
- Structured JSON output supports scripting, diagnostics, reproducibility, and future UI decoupling.
- Clear module boundaries prevent UI or AI code from bypassing `rules` or `migrator` confirmation gates.

### Negative / Trade-offs
- Early releases are less visually inviting for non-technical users until a future desktop UI milestone ships.
- Requires defining and versioning clean data contracts (plan objects, scan summaries, exit codes, error categories) up front.

## Safety & License Impact

- **Safety:** Directly reinforces **SR-2** (explicit textual previews and confirmation tokens bound to `plan_sha256`), **SR-8** (headless testing against temp fixtures), and **SR-1** (enforced separation between `explainer` and `migrator`).
- **License:** Keeps the core permissively reusable as an Apache-2.0 library regardless of which UI toolkit is chosen later (avoiding accidental GPL contamination from UI frameworks).

## Revisit Triggers

- Once core scanning, deterministic rules, FTS5 retrieval, and the first 3–5 supported recipes pass VM end-to-end tests, initiate a dedicated ADR to select the desktop UI shell.
- Revisit the JSON/API contract if IPC latency or streaming progress requirements (e.g., real-time copy progress bars) expose gaps in the initial contract.
