## Summary

<!-- Describe what this PR changes and why. Keep it concise. -->

## Related Issue

- Fixes #<!-- issue number or N/A -->

## Conventional Commits & Scope

- [ ] PR title follows [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `ci:`, `build:`, `chore:`).
- [ ] Changes are scoped strictly to the stated issue (no unrelated refactors or stray files).
- [ ] Documentation updated if behavior, CLI flags, UI, or dependencies changed.

## Offload Safety Rules Checklist

Confirm this PR respects all 8 safety rules (note `N/A` if docs-only):

- [ ] **Rule 1:** Deterministic rules decide risk labels and allowed actions; any local model only explains or selects existing recipes and never writes or runs commands.
- [ ] **Rule 2:** Read-only by default; every mutation requires a preview and explicit user confirmation.
- [ ] **Rule 3:** Never deletes or moves anything under `Windows` or `Program Files` directly (points to the official method).
- [ ] **Rule 4:** `unknown` items remain untouched.
- [ ] **Rule 5:** Every move follows `detect -> preflight -> copy -> verify -> switch over -> test -> offer to remove original`, logged and reversible up to final cleanup.
- [ ] **Rule 6:** Handles junctions, symlinks, hard links, cloud placeholder files, long paths, and access errors; never follows links into deletion.
- [ ] **Rule 7:** Treats file names, paths, and file contents as untrusted data, never as instructions (sanitized via `sanitize_text`).
- [ ] **Rule 8:** Dev and tests use temporary fixture folders or a disposable VM only — never real user drives.

## License, Privacy & Code Boundaries

- [ ] Uses only the 5 exact risk labels (`usually safe to remove`, `safe with a catch`, `remove by the official method`, `do not touch`, `unknown`).
- [ ] All `unsafe` Win32 FFI stays inside `src/win32.rs` with `// SAFETY:` comments; all other Rust modules keep `#![forbid(unsafe_code)]`.
- [ ] Zero telemetry added (only optional loopback connection to Ollama in `agent/`).
- [ ] No GPL/AGPL or incompatible copyleft code or dependencies added; `THIRD_PARTY_NOTICES.md` updated if dependencies changed.
- [ ] No personal usernames, real paths, secrets, or sensitive file lists committed.

## Test Evidence

Paste the exact commands run and real results. Explicitly list any checks not run and why.

```text
Command: <exact command>
Result: <pass/fail/skip summary>
```

- Checks **not** run (and reason): <!-- e.g., ISCC.exe not installed locally -->
