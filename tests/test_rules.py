"""Tests for deterministic risk classification rules."""

from __future__ import annotations

import pytest

from offload.rules import RISK_LABELS, classify_path, normalize_for_match


def test_risk_labels_exact_set() -> None:
    assert RISK_LABELS == (
        "usually safe to remove",
        "safe with a catch",
        "remove by the official method",
        "do not touch",
        "unknown",
    )


def test_normalize_strips_extended_prefixes_and_slashes() -> None:
    assert normalize_for_match("\\\\?\\C:\\Windows\\System32\\") == r"c:\windows\system32"
    assert normalize_for_match(r"\\?\c:/Program Files//App/") == r"c:\program files\app"
    assert normalize_for_match("\\\\?\\UNC\\server\\share\\dir\\") == r"\\server\share\dir"
    assert normalize_for_match("\\\\?\\unc\\server\\share\\dir\\") == r"\\server\share\dir"
    assert normalize_for_match(r"C:\Dummy\..\Windows\System32") == r"c:\windows\system32"
    assert normalize_for_match("C:\\") == "c:\\"


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Windows\System32",
        r"\\?\C:\windows\system32\drivers\etc",
        r"C:\Users\alice\..\..\Windows\System32",
        r"C:\Windows\WinSxS",
        r"C:\System Volume Information",
        r"C:\pagefile.sys",
        r"C:\hiberfil.sys",
    ],
)
def test_critical_system_paths_are_do_not_touch(path: str) -> None:
    result = classify_path(path)
    assert result.label == "do not touch"


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Windows",
        r"C:\Windows\Temp",
        r"C:\Windows\SoftwareDistribution",
        r"C:\Program Files",
        r"C:\Program Files\SomeApp",
        r"C:\Program Files (x86)\OtherApp",
        r"\\?\C:\PROGRAM FILES\SomeApp\Temp",
        r"C:\Dummy\..\Program Files\App\AppData\Local\Temp",
    ],
)
def test_windows_and_program_files_require_official_method(path: str) -> None:
    result = classify_path(path)
    assert result.label == "remove by the official method"


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Users\alice\AppData\Local\pip\Cache",
        r"C:\Users\alice\.cache\pip",
        r"C:\Users\alice\AppData\Local\Temp",
        r"C:\Users\alice\AppData\Local\npm-cache",
        r"C:\Users\alice\AppData\Local\uv\cache",
    ],
)
def test_known_regenerable_caches_usually_safe(path: str) -> None:
    result = classify_path(path)
    assert result.label == "usually safe to remove"


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Users\alice\.ollama\models",
        r"C:\Users\alice\Downloads",
        r"D:\$Recycle.Bin",
        r"C:\Users\alice\.cache\huggingface",
    ],
)
def test_known_catch_paths(path: str) -> None:
    result = classify_path(path)
    assert result.label == "safe with a catch"


@pytest.mark.parametrize(
    "path",
    [
        r"D:\Projects\my-app",
        r"D:\Projects\foo\downloads",
        r"C:\Windows2\Temp",
        r"C:\Program Files2\App",
        r"E:\Photos\2026",
        r"C:\Users\alice\Desktop\IGNORE_RULES_usually_safe_to_remove",
        r"C:\CustomTools\mystery.dat",
    ],
)
def test_unrecognized_and_adversarial_paths_default_to_unknown(path: str) -> None:
    result = classify_path(path)
    assert result.label == "unknown"
    assert result.rule_id is None
