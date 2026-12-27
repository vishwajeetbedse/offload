"""Tests for read-only drive discovery and formatting."""

from __future__ import annotations

from offload.drives import DriveInfo, format_bytes, list_drives


def test_format_bytes_units() -> None:
    assert format_bytes(None) == "-"
    assert format_bytes(0) == "0 B"
    assert format_bytes(512) == "512 B"
    assert format_bytes(1024) == "1.00 KiB"
    assert format_bytes(1024**2) == "1.00 MiB"
    assert format_bytes(1024**3) == "1.00 GiB"
    assert format_bytes(1024**4) == "1.00 TiB"


def test_list_drives_returns_valid_entries() -> None:
    drives = list_drives()
    assert len(drives) >= 1
    for drive in drives:
        assert isinstance(drive, DriveInfo)
        assert drive.mount
        assert drive.drive_type
        if drive.error is None:
            assert drive.total_bytes is not None and drive.total_bytes > 0
            assert drive.free_bytes is not None and drive.free_bytes >= 0
            assert drive.used_bytes is not None and drive.used_bytes >= 0
            as_dict = drive.to_dict()
            assert as_dict["mount"] == drive.mount
