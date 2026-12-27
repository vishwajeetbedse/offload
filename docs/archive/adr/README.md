# Architecture Decision Records (ADRs)

This directory tracks significant architectural, tooling, and safety decisions for **Offload**. All Milestone 0 baseline ADRs are currently marked **`Proposed`** and should be reviewed and promoted to `Accepted` (or revised) as implementation milestones validate assumptions.

## Index

| ADR | Title | Status | Date |
| --- | --- | --- | --- |
| [0001](./0001-python-sqlite-ollama.md) | Python, SQLite, and Optional Loopback Ollama Baseline Stack | Proposed | 2026-12-27 |
| [0002](./0002-core-engine-cli-first.md) | Decoupled Core Engine with CLI-First Interface | Proposed | 2026-12-27 |
| [0003](./0003-declarative-recipe-format.md) | Declarative Schema-Validated Recipe Format | Proposed | 2026-12-27 |
| [0004](./0004-sqlite-fts5-before-vectors.md) | SQLite FTS5 Lexical Retrieval Before Vector Databases | Proposed | 2026-12-27 |
| [0005](./0005-pyinstaller-inno-setup.md) | Windows Distribution via PyInstaller and Inno Setup | Proposed | 2026-12-27 |

## ADR Status Lifecycle

- **Proposed:** Baseline decision documented for review; not yet locked by shipped implementation.
- **Accepted:** Agreed upon by maintainers and actively guiding implementation.
- **Superseded:** Replaced by a newer ADR (keep the original file and link to the replacement).
- **Deprecated:** No longer relevant to the current architecture.

## Template for New ADRs

```markdown
# ADR-NNNN: Short Descriptive Title

- **Status:** Proposed
- **Date:** YYYY-MM-DD
- **Related:** [requirements.md](../requirements.md) · [architecture.md](../architecture.md)

## Context
What problem, constraint, or trade-off forces this decision?

## Decision
What exact choice are we making?

## Alternatives Considered
- **Option A:** Pros / cons / why not chosen.
- **Option B:** Pros / cons / why not chosen.

## Consequences
### Positive
- ...

### Negative / Trade-offs
- ...

## Safety & License Impact
How does this interact with Safety Rules SR-1..SR-8 and Apache-2.0 compliance?

## Revisit Triggers
Under what concrete evidence or milestone outcome should we revisit this decision?
```
