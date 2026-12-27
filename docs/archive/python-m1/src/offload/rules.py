"""Deterministic, rule-based path classification using the five exact risk labels."""

from __future__ import annotations

import ntpath
import os
import re
from dataclasses import dataclass
from typing import Literal

RiskLabel = Literal[
    "usually safe to remove",
    "safe with a catch",
    "remove by the official method",
    "do not touch",
    "unknown",
]

RISK_LABELS: tuple[RiskLabel, ...] = (
    "usually safe to remove",
    "safe with a catch",
    "remove by the official method",
    "do not touch",
    "unknown",
)

_EXTENDED_UNC_PREFIX = "\\\\?\\unc\\"
_EXTENDED_PREFIX = "\\\\?\\"
_DEVICE_PREFIX = "\\\\.\\"
_MULTI_SLASH_RE = re.compile(r"\\+")
_USER_DOWNLOADS_RE = re.compile(r"\\users\\[^\\]+\\downloads$")


@dataclass(frozen=True, slots=True)
class Classification:
    """Deterministic classification result for a single path."""

    label: RiskLabel
    rule_id: str | None
    reason: str


@dataclass(frozen=True, slots=True)
class _PrefixRule:
    rule_id: str
    label: RiskLabel
    reason: str
    prefixes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _SegmentRule:
    rule_id: str
    label: RiskLabel
    reason: str
    suffixes: tuple[str, ...]


def normalize_for_match(path: str) -> str:
    """Canonicalize a path (including `.`/`..`) for case-insensitive Windows rule matching."""
    cleaned = path.replace("/", "\\")
    lower = cleaned.lower()
    if lower.startswith(_EXTENDED_UNC_PREFIX):
        cleaned = "\\\\" + cleaned[len(_EXTENDED_UNC_PREFIX) :]
    elif lower.startswith((_EXTENDED_PREFIX, _DEVICE_PREFIX)):
        cleaned = cleaned[4:]

    cleaned = ntpath.normpath(cleaned)
    is_unc = cleaned.startswith("\\\\")
    cleaned = _MULTI_SLASH_RE.sub(r"\\", cleaned)
    if is_unc:
        cleaned = "\\" + cleaned

    # Keep drive root trailing backslash (e.g. "c:\\"), strip on subdirectories.
    if len(cleaned) > 3 and cleaned.endswith("\\"):
        cleaned = cleaned.rstrip("\\")
    return cleaned.lower()


def _matches_prefix(norm_path: str, prefix: str) -> bool:
    norm_prefix = normalize_for_match(prefix)
    if not norm_prefix:
        return False
    if norm_path == norm_prefix:
        return True
    if norm_prefix.endswith("\\"):
        return norm_path.startswith(norm_prefix)
    return norm_path.startswith(norm_prefix + "\\")


def _matches_suffix(norm_path: str, suffix: str) -> bool:
    norm_suffix = suffix.replace("/", "\\").lower().strip("\\")
    return norm_path == norm_suffix or norm_path.endswith("\\" + norm_suffix)


def _system_roots() -> tuple[str, str, str, str]:
    win_dir = (os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows").replace(
        "/", "\\"
    )
    pf = os.environ.get("PROGRAMFILES") or r"C:\Program Files"
    pf86 = os.environ.get("PROGRAMFILES(X86)") or r"C:\Program Files (x86)"
    pfw64 = os.environ.get("PROGRAMW6432") or pf
    return (win_dir, pf, pf86, pfw64)


def _build_rules() -> tuple[tuple[_PrefixRule, ...], tuple[_SegmentRule, ...]]:
    win_dir, pf, pf86, pfw64 = _system_roots()
    drive_root = win_dir[:3] if len(win_dir) >= 3 and win_dir[1:3] == ":\\" else "C:\\"

    # Order matters: more specific rules (do not touch) precede broad OS/program roots.
    # Nothing under Windows or Program Files is ever marked usually safe or safe with a catch.
    prefix_rules = (
        _PrefixRule(
            rule_id="os-critical-system",
            label="do not touch",
            reason="Critical Windows system directory or recovery store.",
            prefixes=(
                os.path.join(win_dir, "System32"),
                os.path.join(win_dir, "SysWOW64"),
                os.path.join(win_dir, "WinSxS"),
                os.path.join(win_dir, "Boot"),
                os.path.join(win_dir, "Installer"),
                os.path.join(win_dir, "servicing"),
                os.path.join(drive_root, "System Volume Information"),
                os.path.join(drive_root, "Recovery"),
                os.path.join(drive_root, "Boot"),
                os.path.join(drive_root, "pagefile.sys"),
                os.path.join(drive_root, "hiberfil.sys"),
                os.path.join(drive_root, "swapfile.sys"),
            ),
        ),
        _PrefixRule(
            rule_id="os-windows-root",
            label="remove by the official method",
            reason=(
                "Under Windows. Never move or delete directly; use Windows Settings, "
                "Storage Sense, or Disk Cleanup."
            ),
            prefixes=(win_dir, os.path.join(drive_root, "Windows.old")),
        ),
        _PrefixRule(
            rule_id="os-program-files",
            label="remove by the official method",
            reason=(
                "Under Program Files. Never move or delete directly; use the app's "
                "uninstaller or Windows Installed Apps settings."
            ),
            prefixes=(pf, pf86, pfw64),
        ),
    )

    segment_rules = (
        _SegmentRule(
            rule_id="cache-pip",
            label="usually safe to remove",
            reason="pip download/wheel cache; regenerated automatically on install.",
            suffixes=(r"appdata\local\pip\cache", r".cache\pip"),
        ),
        _SegmentRule(
            rule_id="cache-user-temp",
            label="usually safe to remove",
            reason="User temporary folder; active files may be locked by running apps.",
            suffixes=(r"appdata\local\temp",),
        ),
        _SegmentRule(
            rule_id="cache-npm",
            label="usually safe to remove",
            reason="npm package cache; rebuilt automatically if cleared.",
            suffixes=(r"appdata\local\npm-cache",),
        ),
        _SegmentRule(
            rule_id="cache-uv",
            label="usually safe to remove",
            reason="uv package cache; rebuilt automatically if cleared.",
            suffixes=(r"appdata\local\uv\cache",),
        ),
        _SegmentRule(
            rule_id="cache-cargo-registry",
            label="safe with a catch",
            reason="Cargo registry cache; safe to rebuild, but crates must be re-downloaded.",
            suffixes=(r".cargo\registry\cache",),
        ),
        _SegmentRule(
            rule_id="models-ollama",
            label="safe with a catch",
            reason="Ollama model weights; moving or removing avoids re-download only if relocated.",
            suffixes=(r".ollama\models",),
        ),
        _SegmentRule(
            rule_id="models-huggingface",
            label="safe with a catch",
            reason="Hugging Face model cache; removing forces large re-downloads.",
            suffixes=(r"appdata\local\huggingface\hub", r".cache\huggingface"),
        ),
        _SegmentRule(
            rule_id="cache-browser",
            label="safe with a catch",
            reason="Browser cache; clearing frees space but slows subsequent page loads.",
            suffixes=(
                r"appdata\local\google\chrome\user data\default\cache",
                r"appdata\local\microsoft\edge\user data\default\cache",
            ),
        ),
        _SegmentRule(
            rule_id="recycle-bin",
            label="safe with a catch",
            reason="Recycle Bin; emptying frees space permanently.",
            suffixes=(r"$recycle.bin",),
        ),
    )

    return prefix_rules, segment_rules


def classify_path(path: str) -> Classification:
    """Classify a path deterministically. Defaults to `unknown`."""
    norm = normalize_for_match(path)
    prefix_rules, segment_rules = _build_rules()

    for prule in prefix_rules:
        if any(_matches_prefix(norm, prefix) for prefix in prule.prefixes):
            return Classification(label=prule.label, rule_id=prule.rule_id, reason=prule.reason)

    if _USER_DOWNLOADS_RE.search(norm):
        return Classification(
            label="safe with a catch",
            rule_id="user-downloads",
            reason="User Downloads folder; often contains files you still want to keep.",
        )

    for srule in segment_rules:
        if any(_matches_suffix(norm, suffix) for suffix in srule.suffixes):
            return Classification(label=srule.label, rule_id=srule.rule_id, reason=srule.reason)

    return Classification(
        label="unknown",
        rule_id=None,
        reason="No matching rule. Leave untouched.",
    )
