# Security Policy

Offload operates near user files and storage configuration, so safety and security bugs are treated with the highest priority.

## Supported Versions

Offload is currently in **Milestone 0 (Specification & Design)** with no executable releases yet.

| Version | Supported | Notes |
| --- | --- | --- |
| `0.0.x` (Milestone 0) | Design & documentation only | No executable binaries or packages released yet |

Once executable releases begin, this table will list actively patched release lines.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

To report a vulnerability privately:

1. Use **GitHub Private Vulnerability Reporting** on this repository (once enabled by the maintainer), **or**
2. Contact the maintainer privately at **[INSERT SECURITY CONTACT EMAIL]**.

Please include:

- A description of the issue and its potential impact (for example: unintended deletion, symlink traversal, recipe/command injection, or privacy leak)
- Steps to reproduce using temporary fixture folders or a VM (never real user data)
- Any suggested mitigation or affected specification/file paths

Maintainers will aim to acknowledge reports promptly, validate the issue, coordinate a fix, and disclose responsibly after a patch or specification update is available.

## Threat Model

See [docs/threat-model.md](docs/threat-model.md) for the project threat model, trust boundaries, and mitigation plan.

## Security & Safety Invariants

Reports violating any of the following invariants are considered high severity:

- **No arbitrary command execution from the model:** Deterministic rules decide risk labels and allowed actions; the local model only explains and selects from existing recipes.
- **Read-only default & explicit confirmation:** No destructive or mutating action without preview and explicit user confirmation.
- **Protected system locations:** Nothing under `Windows` or `Program Files` may be moved or deleted directly.
- **Safe link & edge-case handling:** Junctions, symlinks, hard links, cloud placeholder files, long paths, and access errors must never cause traversal into an unintended deletion or move.
- **Untrusted file data:** File names and file contents must be treated strictly as untrusted data, never as instructions or prompt input trusted for control flow.
- **Local-only boundary:** No file metadata, contents, or telemetry may leave the user's device. Any Ollama integration must stay on local loopback (`127.0.0.1` / `localhost`).
- **Recipe integrity:** Declarative recipes must conform to the validated schema and never silently bypass preflight, verification, or undo steps.
