"""Fixture tests for scanner edge cases (temp folders only)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from offload.scanner import (
    FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT,
    IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_SYMLINK,
    classify_reparse,
    is_cloud_placeholder,
    is_cloud_reparse_tag,
    scan_path,
    strip_extended_path,
    to_extended_path,
)


def _write_bytes(path: Path, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"a" * size)


def test_basic_scan_and_top_folders_and_read_only(tmp_path: Path) -> None:
    big = tmp_path / "big"
    small = tmp_path / "small"
    nested = big / "nested"
    _write_bytes(big / "one.bin", 1000)
    _write_bytes(nested / "two.bin", 500)
    _write_bytes(small / "three.bin", 200)
    _write_bytes(tmp_path / "root_file.bin", 50)

    before = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))
    result = scan_path(str(tmp_path), top=2)
    after = sorted(p.relative_to(tmp_path) for p in tmp_path.rglob("*"))

    assert before == after
    assert result.file_count == 4
    assert result.dir_count == 4  # root + big + nested + small
    assert result.logical_bytes == 1750
    assert result.unique_bytes == 1750
    assert result.local_bytes == 1750
    assert result.error_count == 0
    assert len(result.top_folders) == 2
    assert Path(result.top_folders[0].path) == big
    assert result.top_folders[0].unique_bytes == 1500
    assert result.top_folders[0].file_count == 2
    assert Path(result.top_folders[1].path) == nested
    assert result.top_folders[1].unique_bytes == 500


def test_missing_or_file_root_raises(tmp_path: Path) -> None:
    missing = tmp_path / "nope"
    with pytest.raises(FileNotFoundError):
        scan_path(str(missing))

    f = tmp_path / "file.txt"
    f.write_text("hi", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        scan_path(str(f))


def test_extended_path_helpers() -> None:
    if sys.platform == "win32":
        ext = to_extended_path(r"C:\Temp\example")
        assert ext == r"\\?\C:\Temp\example"
        assert strip_extended_path(ext) == r"C:\Temp\example"
        assert strip_extended_path(r"\\?\UNC\srv\share\a") == r"\\srv\share\a"
    else:
        assert strip_extended_path("/tmp/a") == "/tmp/a"


def test_reparse_and_cloud_helpers() -> None:
    assert classify_reparse(0, 0) is None
    assert classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT) == "junction"
    assert classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_SYMLINK) == "symlink"
    assert classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, 0x9000001A) == "cloud"
    assert classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, 0x9000301A) == "cloud"
    assert classify_reparse(FILE_ATTRIBUTE_REPARSE_POINT, 0x1234) == "reparse_point"
    assert is_cloud_reparse_tag(0x9000001A) is True
    assert is_cloud_reparse_tag(0x9000F01A) is True
    assert is_cloud_reparse_tag(IO_REPARSE_TAG_MOUNT_POINT) is False

    assert is_cloud_placeholder(0) is False
    assert is_cloud_placeholder(FILE_ATTRIBUTE_OFFLINE) is True
    assert is_cloud_placeholder(FILE_ATTRIBUTE_RECALL_ON_OPEN) is True
    assert is_cloud_placeholder(FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) is True


def test_long_path_over_260_chars(tmp_path: Path) -> None:
    nested = tmp_path
    for i in range(10):
        nested = nested / (f"segment_{i}_" + "x" * 28)
    target_file = nested / "deep.bin"
    ext_dir = to_extended_path(str(nested))
    ext_file = to_extended_path(str(target_file))
    assert len(strip_extended_path(ext_file)) > 260

    os.makedirs(ext_dir, exist_ok=True)
    with open(ext_file, "wb") as fh:
        fh.write(b"z" * 1234)

    result = scan_path(str(tmp_path), top=20)
    assert result.file_count == 1
    assert result.unique_bytes == 1234
    assert result.error_count == 0


def test_hard_link_deduplication(tmp_path: Path) -> None:
    a = tmp_path / "a.bin"
    b = tmp_path / "sub" / "b.bin"
    _write_bytes(a, 2048)
    b.parent.mkdir()
    try:
        os.link(a, b)
    except OSError as exc:
        pytest.skip(f"Hard links not permitted in this environment: {exc}")

    dedup = scan_path(str(tmp_path), check_hardlinks=True)
    assert dedup.file_count == 2
    assert dedup.logical_bytes == 4096
    assert dedup.unique_bytes == 2048
    assert dedup.hardlink_duplicate_count == 1
    assert dedup.hardlink_saved_bytes == 2048

    raw = scan_path(str(tmp_path), check_hardlinks=False)
    assert raw.logical_bytes == 4096
    assert raw.unique_bytes == 4096
    assert raw.hardlink_duplicate_count == 0


def test_junction_not_followed_and_no_loop(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("NTFS junctions are Windows-only")

    real_dir = tmp_path / "real"
    _write_bytes(real_dir / "payload.bin", 1024)
    junc_dir = real_dir / "loop_to_real"
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junc_dir), str(real_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip(f"Creating NTFS junction not permitted here: {proc.stderr.strip()}")

    result = scan_path(str(tmp_path))
    assert result.junction_count == 1
    assert result.file_count == 1
    assert result.unique_bytes == 1024
    assert result.error_count == 0


def test_symlink_not_followed(tmp_path: Path) -> None:
    external = tmp_path / "external"
    scan_root = tmp_path / "root"
    _write_bytes(external / "secret.bin", 4096)
    _write_bytes(scan_root / "local.bin", 100)
    link_dir = scan_root / "ext_link"
    try:
        os.symlink(external, link_dir, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Creating symlinks not permitted in this environment: {exc}")

    result = scan_path(str(scan_root))
    assert result.symlink_count == 1
    assert result.file_count == 1
    assert result.unique_bytes == 100


def test_cloud_placeholder_never_opened_or_lstated(tmp_path: Path) -> None:
    stub = tmp_path / "cloud_stub.bin"
    stub.write_bytes(b"s" * 512)

    real_scandir = os.scandir

    class _FakeEntry:
        def __init__(self, real: os.DirEntry[str]) -> None:
            self._real = real
            self.path = real.path
            self.name = real.name

        def stat(self, *, follow_symlinks: bool = True) -> SimpleNamespace:
            assert follow_symlinks is False
            # Real OneDrive Files On-Demand sets REPARSE_POINT + IO_REPARSE_TAG_CLOUD*
            # alongside RECALL_ON_DATA_ACCESS.
            return SimpleNamespace(
                st_size=999_999,
                st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
                st_reparse_tag=0x9000001A,
                st_nlink=0,
                st_ino=0,
                st_dev=0,
            )

        def is_dir(self, *, follow_symlinks: bool = True) -> bool:
            assert follow_symlinks is False
            return False

        def is_symlink(self) -> bool:
            return False

    class _FakeScanCtx:
        def __init__(self, path: str) -> None:
            self._ctx = real_scandir(path)

        def __enter__(self) -> list[_FakeEntry]:
            return [_FakeEntry(e) for e in self._ctx.__enter__()]

        def __exit__(self, *args: object) -> None:
            self._ctx.__exit__(*args)

    def _boom_lstat(_path: str) -> None:
        raise AssertionError("os.lstat must not be called on cloud placeholders")

    def _boom_open(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("open() must not be called during scanning")

    with (
        patch("offload.scanner.os.scandir", side_effect=_FakeScanCtx),
        patch("offload.scanner.os.lstat", side_effect=_boom_lstat),
        patch("builtins.open", side_effect=_boom_open),
    ):
        result = scan_path(str(tmp_path), check_hardlinks=True)

    assert result.file_count == 1
    assert result.cloud_placeholder_count == 1
    assert result.cloud_placeholder_bytes == 999_999
    assert result.local_bytes == 0
    assert result.logical_bytes == 999_999
    assert result.unique_bytes == 999_999


def test_access_error_recorded_and_scan_continues(tmp_path: Path) -> None:
    good = tmp_path / "good"
    blocked = tmp_path / "blocked"
    _write_bytes(good / "ok.bin", 300)
    blocked.mkdir()

    real_scandir = os.scandir

    def _fake_scandir(path: str) -> object:
        if strip_extended_path(path).lower() == str(blocked).lower():
            raise PermissionError(13, "Access is denied", path)
        return real_scandir(path)

    with patch("offload.scanner.os.scandir", side_effect=_fake_scandir):
        result = scan_path(str(tmp_path))

    assert result.file_count == 1
    assert result.unique_bytes == 300
    assert result.error_count == 1
    assert Path(result.errors[0].path) == blocked


def test_st_ino_zero_does_not_deduplicate_distinct_files(tmp_path: Path) -> None:
    _write_bytes(tmp_path / "one.bin", 100)
    _write_bytes(tmp_path / "two.bin", 200)

    def _fake_lstat(_path: str) -> SimpleNamespace:
        return SimpleNamespace(st_nlink=2, st_ino=0, st_dev=1)

    with patch("offload.scanner.os.lstat", side_effect=_fake_lstat):
        result = scan_path(str(tmp_path), check_hardlinks=True)

    assert result.file_count == 2
    assert result.unique_bytes == 300
    assert result.hardlink_duplicate_count == 0


def test_max_errors_truncation_flag(tmp_path: Path) -> None:
    for i in range(3):
        (tmp_path / f"bad_{i}").mkdir()

    real_scandir = os.scandir

    def _fake_scandir(path: str) -> object:
        if "bad_" in path:
            raise PermissionError(13, "Access is denied", path)
        return real_scandir(path)

    with patch("offload.scanner.os.scandir", side_effect=_fake_scandir):
        result = scan_path(str(tmp_path), max_errors=2)

    assert result.error_count == 3
    assert result.errors_truncated is True
    assert len(result.errors) == 2
