"""Tests for the read-only CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from offload.cli import main, sanitize_text


def test_sanitize_text_escapes_ansi_and_bidi() -> None:
    raw = "bad\x1b[31mname\u202eexe\n"
    cleaned = sanitize_text(raw)
    assert "\x1b" not in cleaned
    assert "\u202e" not in cleaned
    assert "\n" not in cleaned
    assert r"\x1b" in cleaned
    assert r"\u202e" in cleaned


def test_cli_drives_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["drives", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, list)
    assert len(payload) >= 1
    assert "mount" in payload[0]
    assert "filesystem" in payload[0]


def test_cli_drives_table(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["drives"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Drive" in out
    assert "Free" in out


def test_cli_scan_json_and_top_20_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for i in range(25):
        folder = tmp_path / f"dir_{i:02d}"
        folder.mkdir()
        (folder / "f.bin").write_bytes(b"x" * (i + 1) * 10)

    rc = main(["scan", str(tmp_path), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["file_count"] == 25
    assert payload["root_risk_label"] == "unknown"
    assert len(payload["top_folders"]) == 20
    assert payload["top_folders"][0]["unique_bytes"] >= payload["top_folders"][-1]["unique_bytes"]


def test_cli_scan_text_sanitizes_untrusted_folder_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    weird = tmp_path / "ok_\u202e_hidden"
    weird.mkdir()
    (weird / "a.bin").write_bytes(b"1234")

    rc = main(["scan", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "\u202e" not in out
    assert r"\u202e" in out
    assert "Largest 1 subfolder(s)" in out


def test_cli_scan_missing_path_returns_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = main(["scan", str(tmp_path / "does_not_exist")])
    assert rc == 1
    assert "Error:" in capsys.readouterr().err


def test_cli_scan_no_hardlinks_and_negative_top(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "a.bin").write_bytes(b"12345")
    rc = main(["scan", str(tmp_path), "--no-hardlinks", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["check_hardlinks"] is False

    rc_bad = main(["scan", str(tmp_path), "--top", "-1"])
    assert rc_bad == 2
    assert "Error:" in capsys.readouterr().err
