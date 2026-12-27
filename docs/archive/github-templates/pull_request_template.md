## Summary

<!-- Describe what this PR changes and why. Keep it concise. -->

## Related Milestone / Issue

- Milestone: <!-- e.g., M0, M1, M4 -->
- Issue: <!-- e.g., Fixes #123 or N/A -->

## Conventional Commits & Scope

- [ ] PR title follows [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `ci:`, `build:`, `chore:`).
- [ ] Changes are scoped strictly to the stated milestone/issue (no unrelated refactors or stray files).
- [ ] `CHANGELOG.md` updated under `[Unreleased]` (if user-facing).

## Safety Rules Checklist

Confirm this PR respects all 8 Offload Safety Rules (check N/A in notes if docs-only):

- [ ] **Rule 1:** Deterministic rules decide risk labels and allowed actions; any LLM only explains/selects existing recipes and never writes or runs commands.
- [ ] **Rule 2:** Default read-only; any change requires preview + explicit user confirmation.
- [ ] **Rule 3:** Never deletes or moves anything under `Windows` or `Program Files` directly (points to official method).
- [ ] **Rule 4:** `unknown` items remain untouched.
- [ ] **Rule 5:** Every move follows `detect -> preflight -> copy -> verify -> switch over -> test -> offer to remove original`, logged and reversible up to `cleanup_original`.
- [ ] **Rule 6:** Handles junctions, symlinks, hard links, cloud placeholder files, long paths, and access errors; never follows links into deletion.
- [ ] **Rule 7:** Treats file names and file contents strictly as untrusted data, never as instructions.
- [ ] **Rule 8:** Dev/tests use temporary fixture folders or a disposable VM only — never real drives.

## Recipe, Docs & License Checklist

- [ ] Uses only the 5 exact risk labels (`usually safe to remove`, `safe with a catch`, `remove by the official method`, `do not touch`, `unknown`).
- [ ] If adding/updating a recipe: conforms to `docs/recipe-format.md` (no shell commands/scripts, valid `https://` official docs URL, `[undo]` included).
- [ ] Zero telemetry added (only optional `localhost` connection to Ollama).
- [ ] No new GPL/AGPL or incompatible dependencies added; `THIRD_PARTY_NOTICES.md` updated if dependencies changed.
- [ ] No personal paths, usernames, secrets, or sensitive file lists committed.

## Test Evidence

> **Never claim a test passed without running it.** Paste the exact commands actually run and their real results. Explicitly list any tests not run and why.

```text
Command: <exact command run>
Result: <exit code, pass/fail/skip summary>
```

- Tests/checks **not** run (and reason): <!-- e.g., vm_only tests not run locally -->

## Independent Reviewer Checklist

- [ ] Verified safety rules and failure/rollback paths (not just the happy path).
- [ ] Verified test evidence matches the PR diff and no unrun checks are claimed as passing.
- [ ] Verified license/notice compliance and absence of telemetry or arbitrary command execution.
