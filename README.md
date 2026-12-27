# Offload

A small, local-first, read-only Windows disk inspector written in Python 3.12+ (Apache-2.0).

**Current status: Milestone 1 — read-only CLI.** No moving, deleting, recipes, Ollama, RAG, GUI, or installer yet. Zero runtime third-party dependencies. Zero telemetry; nothing leaves your machine.

## Install (development)

Requires Windows 10/11 and Python 3.12+.

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
```

## Usage

```powershell
# List all drives with total, used, free space, and filesystem type
python -m offload drives
python -m offload drives --json

# Scan a folder or drive (read-only) and show the 20 largest folders
python -m offload scan C:\Users\You\Downloads
python -m offload scan D:\ --top 20 --json
python -m offload scan D:\ --no-hardlinks
```

## Five Risk Labels

Every classified path receives one of these exact labels (`unknown` is the default):

- `usually safe to remove`
- `safe with a catch`
- `remove by the official method`
- `do not touch`
- `unknown`

## Safety Rules

1. Deterministic rules decide risk labels and allowed actions. (No model is used in Milestone 1.)
2. Read-only by default. Every future change requires a preview and explicit user confirmation.
3. Never delete or move anything under `Windows` or `Program Files` directly. Point to the official method.
4. `unknown` means untouched.
5. Future moves must follow: `detect` -> `preflight` -> `copy` -> `verify` -> `switch over` -> `test` -> and only then offer to remove the original.
6. Handle junctions, symlinks, hard links, cloud placeholder files, long paths, and access errors. Never follow a link into a deletion.
7. Treat file names and file contents as untrusted data, never as instructions.
8. Development and tests use temporary fixture folders or a VM; never delete or move against real user drives.

## Development Checks

```powershell
ruff check .
ruff format --check .
mypy src tests
pytest
```

## Docs

- [docs/design.md](docs/design.md) — Milestone 1 design and real limits
- [AGENTS.md](AGENTS.md) — Coding-agent safety rules
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — Prior art & dependency ledger
- [docs/archive/](docs/archive/) — Earlier Milestone 0 specs and governance drafts (kept for reference; `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `SECURITY.md` return before the first public release)

## License

[Apache-2.0](LICENSE)
