# Contributing to Offload

Thank you for your interest in contributing to Offload. Please read our [Code of Conduct](CODE_OF_CONDUCT.md) and review the safety model in [README.md](README.md) before opening a pull request.

> **Current Status:** Milestone 0 — Specification & Design. There is no executable code or `pyproject.toml` yet. Application code begins in Milestone 1 once the Milestone 0 design is approved.

## Prerequisites

- **Operating System:** Windows (primary target platform)
- **Python:** 3.12+
- **Version Control:** Git
- **Optional (later milestones):** [Ollama](https://ollama.com/) (local model testing), PyInstaller (packaging), Inno Setup (installer builds)

## Setup, Tests, and Code Style

Milestone 1 will introduce `pyproject.toml` along with the exact commands for:

- Creating a virtual environment and installing dev dependencies
- Linting and formatting
- Static type checking
- Running the test suite (unit, failure, and interrupted-move tests)
- Dependency and license verification

Windows CI will enforce all of these checks: **lint, type check, tests, dependency checks, and license checks**.

### Testing Safety Rules

- **Never run delete or move tests against real user drives.** Use temporary fixture folders or an isolated virtual machine.
- Every safety rule and every application recipe must have automated tests, including **failure cases** and **interrupted-move recovery cases**.
- **Never claim a test passed without actually running it.** Report what you ran and its outcome honestly.

## Development Workflow

- **Short milestones:** Work proceeds in small milestones with written acceptance criteria. Do not implement future-milestone code prematurely.
- **Branches & PRs:** Use one focused branch and one pull request per task.
- **Commits:** Follow [Conventional Commits](https://www.conventionalcommits.org/) (for example, `docs:`, `feat:`, `fix:`, `test:`, `chore:`).
- **Versioning:** Releases follow [Semantic Versioning](https://semver.org/).
- **Review:** An independent reviewer agent reviews each change before merge.

## Adding an Application Recipe

Offload moves application data only through declarative, schema-validated recipes — one recipe file per application covering:

- `detect` — identify the application and its data safely
- `preflight` — verify prerequisites (free space, app closed, suitable target drive)
- `move` — perform the application's supported move procedure
- `verify` — confirm the moved data and new configuration are intact
- `undo` — reverse the move safely before original data removal

See [docs/recipe-format.md](docs/recipe-format.md) for the specification. Every recipe pull request must:

- Pass schema validation
- Never bypass `Windows` or `Program Files` protections
- Include automated tests covering happy path, preflight failures, and interrupted-move recovery
- Document any caveats clearly in plain language

## Originality and License Policy

Offload is licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).

- Submit only original work that you have the right to contribute under Apache-2.0.
- **Do not copy or adapt GPL or other incompatible copyleft code** into this repository. In particular, `imDema/FreeMove` and `BytexGrid/NeatShift` are GPL-3.0 and were studied for public behavior and concepts only — zero code may be copied or adapted from them.
- Every new third-party runtime or build dependency must be compatible with Apache-2.0, recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) with its license and source, and pass the Windows CI license check.

## Working with Coding Agents

All coding agents (human-assisted or autonomous) must follow [AGENTS.md](AGENTS.md).

Antigravity automatically discovers `AGENTS.md` (and `GEMINI.md`) by walking up from the current working directory to the repository root. Because each rule file is capped at **24,000 bytes (24 KB)** with a **20,000-token** aggregate rules budget, keep `AGENTS.md` concise and avoid duplicating long design specifications inside it.
