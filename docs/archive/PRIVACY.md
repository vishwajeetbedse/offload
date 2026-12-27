# Privacy Policy

Offload is built to be **local-first** and **private by design**.

> **Current Status:** Milestone 0 — Specification & Design. There is no executable application yet; this document defines binding privacy requirements for all future milestones.

## Summary

- **Zero telemetry:** Offload does not collect analytics, usage metrics, diagnostics, or crash reports.
- **Nothing leaves your device:** Information about your drives, folder structures, file names, file sizes, installed applications, and file contents stays on your machine.
- **No account or cloud required:** Offload works completely offline.

## Optional Local Model (Ollama)

Offload can optionally use a locally installed [Ollama](https://ollama.com/) model to produce plain-language explanations backed by a local knowledge base.

- Communication with Ollama is restricted to the **local loopback interface** (`127.0.0.1` / `localhost`).
- Offload does **not** send prompts, paths, or file metadata to remote LLM providers or external APIs.
- Scanning, risk labeling, reporting, and rule-based advice work fully **without Ollama installed**.

## Local Data Stored on Your Device

Once implemented (Milestone 1+), Offload may store operational state locally on your machine to support fast inspection, search, and reversible moves:

- **Local index (SQLite with FTS5):** Drive capacities, path metadata, sizes, risk labels, and knowledge-base retrieval data.
- **Move & audit logs:** Step-by-step records for `detect`, `preflight`, `copy`, `verify`, `switch over`, `test`, and `undo` actions so moves remain transparent and reversible prior to removing the original.

This local data is:

- Kept strictly on your local disk
- Never uploaded or transmitted off-device
- Never shared with third parties

## Your Control Over Local Data

- You will be able to **inspect** the local SQLite database and plain-text/structured logs directly on disk.
- You will be able to **clear or delete** local scan indexes and logs at any time.
- The planned Windows installer (Inno Setup) will support a **clean uninstall** that removes application files and documents how to remove any remaining user-owned local state.

## Privacy Questions

If you have questions about this privacy policy or believe a component violates the local-first guarantee, please contact **[INSERT CONTACT METHOD]** or report security-related privacy leaks privately per [SECURITY.md](SECURITY.md).
