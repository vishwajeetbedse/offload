# Offload — Prior Art & Differentiation

**Status:** Draft (Milestone 0 Baseline)  
**Date:** 2026-12-27  
**License:** Apache-2.0  
**Related:** [requirements.md](./requirements.md) · [architecture.md](./architecture.md) · [threat-model.md](./threat-model.md)

---

## 1. Purpose & Clean-Room Policy

This document surveys relevant existing Windows disk-analysis, cleanup, and folder-relocation tools to:
- Learn from known failure modes, UX patterns, and architectural trade-offs.
- Document license compatibility clearly.
- Record **clean-room compliance**: **Zero code has been copied or adapted** from any GPL-licensed or proprietary tool listed below. Offload is built from scratch under the Apache-2.0 license.

---

## 2. License Audit Summary

| Project | Repository / Origin | License | Compatible with Apache-2.0 Code Reuse? | Code Copied / Adapted into Offload |
| --- | --- | --- | --- | --- |
| **FreeMove** | `https://github.com/imDema/FreeMove` | **GPL-3.0** | No (strong copyleft) | **None (0%)** |
| **NeatShift** | `https://github.com/BytexGrid/NeatShift` | **GPL-3.0** | No (strong copyleft) | **None (0%)** |
| **WinDirStat** | Conceptual reference (disk usage tree/treemap UX) | **GPL** | No (copyleft) | **None (0%)** |
| **BleachBit** | Conceptual reference (cleanup categorization UX) | **GPL** | No (copyleft) | **None (0%)** |
| **WizTree** | Conceptual reference (fast disk-usage visualization UX) | **Freeware / Proprietary** | No (proprietary) | **None (0%)** |

---

## 3. Detailed Comparison Matrix

| Dimension | FreeMove | NeatShift | WizTree / WinDirStat / BleachBit | **Offload (Planned)** |
| --- | --- | --- | --- | --- |
| **Primary Goal** | Move program folders to another drive and leave a junction/symlink behind. | Modern Windows 11 GUI to move folders/apps/games via symlinks/junctions with backups and restore points. | Disk-usage visualization (WizTree, WinDirStat) or cleanup categories (BleachBit). | Local-first space analysis + risk labeling + **supported-method** relocation + plain-language local explanations. |
| **License** | GPL-3.0 | GPL-3.0 | Proprietary (WizTree); GPL (WinDirStat, BleachBit) | **Apache-2.0** |
| **Relocation Mechanism** | Generic copy/move + NTFS directory junction/symlink at original path. | Generic symlink/junction redirection (with SymLinks Manager dashboard, NeatExplorer, DropZone). | Not designed for app relocation (analysis or deletion). | **App-native / supported method first** (e.g., `OLLAMA_MODELS`, `pip config` / `PIP_CACHE_DIR`, Windows Known Folder Move / `SHSetKnownFolderPath`). |
| **Core OS Directories (`Windows`, `Program Files`)** | Risk of recursive junction loops, hardcoded paths, Windows Update conflicts (`ERROR_NOT_SAME_DEVICE` / `0x80070011`, failed feature upgrades). | Still relies on symlink/junction redirection, which can break apps with hardcoded paths, signature checks, or path validation. | Informational / selective cleanup only. | **Never moves or deletes under `Windows` or `Program Files` directly** (SR-3); always points to official method. |
| **Privilege Posture** | Requires **Administrator** privileges. | Requires **Administrator** privileges. | WizTree typically uses Admin for MFT reads; BleachBit often elevated for system areas. | **Least-privilege default**: standard user for scanning, reporting, FTS5 retrieval, and user-scoped moves. |
| **Default Behavior** | Focused on moving selected folders. | Focused on GUI-guided folder moves + NeatSaves undo + Windows System Restore Points (with selective deletion). | Read-only visualization (WizTree/WinDirStat); preview/delete (BleachBit). | **Read-only by default**; preview + explicit confirmation required for every change (SR-2). |
| **Risk Classification** | None / minimal. | Minimal / user-driven selection. | Size visualization (WizTree/WinDirStat); category checkboxes (BleachBit). | **5 exact deterministic risk labels** (`usually safe to remove`, `safe with a catch`, `remove by the official method`, `do not touch`, `unknown`), with `unknown` = untouched (SR-4). |
| **Move Protocol & Rollback** | Limited rollback if a move fails halfway; vulnerable to mid-move locks/access errors. | NeatSaves lightweight undo/backups & System Restore Point integration; still requires apps closed. | N/A (not a migration engine). | **Strict 7-stage transaction protocol** (`detect` → `preflight` → `copy` → `verify` → `switch over` → `test` → `offer to remove original`) with durable SQLite WAL journal, reversible up to Stage 7 (SR-5). |
| **Windows Filesystem Edge Cases** | Vulnerable to junctions/symlinks recursion and mid-move locks. | Manages created symlinks/junctions; still relies on link redirection. | Varies by tool. | Explicit handling for junctions, symlinks, hard links (file-ID dedup), cloud placeholders (no accidental hydration), long paths (`\\?\`), and ACL errors (SR-6). |
| **Plain-Language Explanations / Local AI** | None. | None. | Minimal static descriptions. | **Built-in optional Ollama (loopback-only) + SQLite FTS5 RAG**, deterministic rules retain 100% authority, full functionality with no model installed (SR-1, SR-7). |
| **Architecture** | Desktop GUI utility. | Windows 11 desktop GUI. | Desktop GUIs (BleachBit also has CLI). | **CLI-first, headless modular core engine** decoupled from any future desktop UI ([ADR-0002](./adr/0002-core-engine-cli-first.md)). |

---

## 4. Lessons Learned from Prior Art

### From FreeMove (GPL-3.0)
- **Known failure mode — System directory symlinking:** Redirecting folders inside `Windows`, `Program Files`, or `ProgramData` can trigger recursive junction loops, break software relying on hardcoded paths, and cause Windows Update failures including `ERROR_NOT_SAME_DEVICE` (`0x80070011`) and failed feature upgrades.
- **Known failure mode — Interrupted moves & locks:** File locks or access errors mid-move leave users with partially relocated folders and limited rollback.
- **Offload takeaway:** Enforce a hard deny-list over `Windows` and `Program Files` (SR-3), verify owning apps are closed in `preflight`, copy to a staging directory and SHA-256 verify before touching configuration, and keep the original untouched until the final separately confirmed stage (SR-5).

### From NeatShift (GPL-3.0)
- **Strength — User safety expectations:** NeatShift highlights that Windows users strongly value undo mechanisms (NeatSaves), visibility into created redirections (SymLinks Manager), and recovery confidence (System Restore Points).
- **Remaining limitation — Generic symlink/junction redirection:** Even with better UX and backups, replacing folders with symlinks/junctions remains fragile for applications with path validation, code-signature checks, or update routines that overwrite links.
- **Offload takeaway:** Provide strong transparency and reversibility via a durable SQLite journal and clear preview/rollback UX, **without** defaulting to generic symlinks when an application provides an official supported relocation method.

### From WizTree, WinDirStat, and BleachBit (Conceptual UX References)
- **WizTree / WinDirStat:** Users need instant answers to *"Which drive is full and what are the biggest consumers?"* before deciding on any action. Clear hierarchical summaries matter.
- **BleachBit:** Grouping items by clear cleanup category and showing previews builds trust—though users often struggle to tell the difference between *"safe cache"*, *"safe with a catch"*, and *"something that needs an official uninstaller."*
- **Offload takeaway:** Pair fast, read-only drive and folder breakdowns with **five unambiguous plain-language risk labels** and local explanations backed by curated documentation.

---

## 5. What Offload Does Differently

1. **Supported/native migration methods over blind symlinking:** Moves use the application's documented mechanism (e.g., Windows Known Folder Move / `SHSetKnownFolderPath`, `PIP_CACHE_DIR` / `pip config`, `OLLAMA_MODELS` env var) via declarative recipes.
2. **Read-only first & zero `Windows`/`Program Files` mutations:** Scan, report, and rule-based guidance run without changing anything; OS/program directories are strictly off-limits for direct moves or deletes.
3. **Explicit 5-label risk model (`unknown` = untouched):** Every item gets a deterministic label so users never have to guess whether an opaque folder is safe to touch.
4. **Strict 7-stage transaction protocol:** Every move is journaled in SQLite WAL and stays reversible up until the separately confirmed final removal of the original copy.
5. **Local-first AI explanations with zero authority over safety:** Optional Ollama + SQLite FTS5 RAG explains findings in plain language and can only select from allow-listed recipes—never write or run commands—and the tool remains fully usable with no model installed.
6. **CLI-first, decoupled core engine under Apache-2.0:** Headless Python core enables rigorous automated fixture testing, scripting (`--json`), and clean permissive open-source reuse.
7. **Least-privilege default:** Standard user execution for scanning, reporting, and user-scoped moves; avoids requiring Administrator by default.
8. **First-class Windows filesystem edge-case handling:** Explicit protection against junction/symlink loops and deletion following, hard-link double-counting, cloud placeholder hydration/data loss, long paths (`\\?\`), and ACL errors.
