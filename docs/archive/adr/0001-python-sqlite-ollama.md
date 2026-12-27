# ADR-0001: Python, SQLite, and Optional Loopback Ollama Baseline Stack

- **Status:** Proposed
- **Date:** 2026-12-27
- **Related:** [requirements.md](../requirements.md) · [architecture.md](../architecture.md) · [threat-model.md](../threat-model.md)

## Context

Offload needs to run reliably on Windows 10 and Windows 11, inspect NTFS/ReFS filesystem metadata accurately, persist scan snapshots and a crash-safe move journal locally, ship zero telemetry, and optionally generate plain-language explanations using a local language model—while remaining fully functional with no model installed.

As an Apache-2.0 open-source project starting from Milestone 0, contributor accessibility, testability in fixture directories, mature Windows API access, and zero external service dependencies matter as much as raw scan speed.

## Decision

Adopt the following baseline stack:
1. **Python (3.12+)** for the core engine, rules, declarative recipe execution, CLI, and test suite, using Windows APIs (via stdlib `os`/`ctypes` or narrowly scoped permissively licensed Win32 bindings) where Python's high-level abstractions fall short (reparse tags, file attributes, volume info, `SHSetKnownFolderPath`).
2. **SQLite (via Python's bundled `sqlite3`, WAL mode)** as the single local persistence engine for scan snapshots, volume metadata, FTS5 knowledge base search, and the 7-stage transaction journal.
3. **Optional local Ollama over loopback HTTP (`127.0.0.1` / `localhost`)** strictly for plain-language explanations and allow-listed recipe selection, with full offline rule-based fallback when Ollama is absent or unavailable.

## Alternatives Considered

- **Rust or Go core engine:**
  - *Pros:* Faster raw scanning, lower baseline memory, native single-binary compilation, fewer antivirus false positives than PyInstaller.
  - *Cons:* Slower contributor onboarding for rule/recipe/KB iteration; heavier initial boilerplate for Windows COM/Shell/FTS5 prototyping. Still viable as a future accelerator if Python benchmarks miss NFR targets.
- **C# / .NET:**
  - *Pros:* First-class Windows integration and native GUI ecosystem (WinUI/WPF).
  - *Cons:* Tighter coupling to the .NET SDK/runtime tooling, less convenient for rapid cross-environment unit testing of pure rule/recipe logic and local AI tooling integration.
- **Client-server DB or DuckDB:**
  - *Pros:* DuckDB offers strong analytical query speeds; Postgres/etc. suit multi-user servers.
  - *Cons:* Overkill or unsuitable for a single-user local desktop utility that needs an embedded, transactional WAL journal and built-in FTS5 with zero extra daemon.
- **Cloud LLM APIs or bundled model weights (`llama.cpp` embedded directly):**
  - *Pros:* Cloud APIs offer larger models; embedded `llama.cpp` removes the need to install Ollama separately.
  - *Cons:* Cloud APIs violate privacy/offline requirements (NFR-1, NFR-3). Bundling model weights or inference binaries massively bloats the installer and adds native-build complexity; Ollama keeps AI cleanly optional and out-of-process.

## Consequences

### Positive
- Single cohesive language for core engine, CLI, rules, tests, and local-AI orchestration.
- SQLite is embedded in Python's standard library (zero extra database server, native FTS5, strong ACID durability in WAL mode).
- Out-of-process loopback Ollama provides clean process isolation between the trusted deterministic core and the untrusted advisory model.
- Works completely offline and without installing any LLM runtime.

### Negative / Trade-offs
- Python filesystem scanning is slower than compiled Rust/C++ NTFS MFT readers; initial performance targets (NFR-6, NFR-7) must be benchmarked early.
- Requires careful low-level Win32 calls for extended-length paths (`\\?\`), reparse-point tags, cloud placeholder flags, and non-following deletion handles.
- Distributing a standalone Windows app requires bundling Python (see [ADR-0005](./0005-pyinstaller-inno-setup.md)).

## Safety & License Impact

- **Safety:** Aligns directly with **SR-1** (Ollama out-of-process, advisory only), **SR-5** (SQLite WAL `synchronous=FULL` journal), **SR-6** (explicit Win32 attribute inspection), and **NFR-1..NFR-3** (local-first, zero telemetry, offline).
- **License:** Python (PSF License), SQLite (Public Domain), and calling an external user-installed Ollama daemon over HTTP are compatible with Apache-2.0. Any added third-party Python packages must pass license review (zero GPL/copyleft).

## Revisit Triggers

- Milestone 1 benchmarks fail to meet NFR-6/NFR-7 (e.g., 100k SSD entries consistently > 15 s cold or peak RSS > 256 MB on 1M entries) even after `os.scandir`/Win32 `FindFirstFileExW` tuning.
- Low-level Win32 handle/COM interop becomes error-prone or unmaintainable in pure Python `ctypes`, justifying a small native/Rust helper module.
- A large share of users require zero-external-setup local AI, prompting consideration of an optional embedded inference plugin.
