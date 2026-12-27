"""Read-only logical drive discovery and capacity reporting."""

from __future__ import annotations

import ctypes
import shutil
import sys
from dataclasses import asdict, dataclass
from typing import Any

_DRIVE_TYPE_NAMES: dict[int, str] = {
    0: "unknown",
    1: "no_root_dir",
    2: "removable",
    3: "fixed",
    4: "remote",
    5: "cdrom",
    6: "ramdisk",
}

_SEM_FAILCRITICALERRORS = 0x0001
_SEM_NOOPENFILEERRORBOX = 0x8000


@dataclass(frozen=True, slots=True)
class DriveInfo:
    """Read-only summary of a single mounted drive."""

    mount: str
    drive_type: str
    filesystem: str | None
    volume_label: str | None
    total_bytes: int | None
    used_bytes: int | None
    free_bytes: int | None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def format_bytes(num_bytes: int | None) -> str:
    """Format byte count using binary IEC units (GiB, MiB, KiB, B)."""
    if num_bytes is None:
        return "-"
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if abs(value) < 1024.0 or unit == "PiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} PiB"


def _win32_drive_letters() -> list[str]:
    if sys.platform != "win32":
        return []
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetLogicalDrives.argtypes = []
    kernel32.GetLogicalDrives.restype = ctypes.c_uint32
    mask = int(kernel32.GetLogicalDrives())
    return [f"{chr(ord('A') + bit)}:\\" for bit in range(26) if mask & (1 << bit)]


def _win32_probe_drive(mount: str) -> DriveInfo:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    kernel32.GetDriveTypeW.restype = ctypes.c_uint32
    kernel32.GetVolumeInformationW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_wchar_p,
        ctypes.c_uint32,
    ]
    kernel32.GetVolumeInformationW.restype = ctypes.c_int

    prev_mode = ctypes.c_uint32(0)
    mode_changed = False
    if hasattr(kernel32, "SetThreadErrorMode"):
        kernel32.SetThreadErrorMode.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.SetThreadErrorMode.restype = ctypes.c_int
        mode_changed = bool(
            kernel32.SetThreadErrorMode(
                _SEM_FAILCRITICALERRORS | _SEM_NOOPENFILEERRORBOX,
                ctypes.byref(prev_mode),
            )
        )

    try:
        dtype_code = int(kernel32.GetDriveTypeW(mount))
        drive_type = _DRIVE_TYPE_NAMES.get(dtype_code, "unknown")

        label_buf = ctypes.create_unicode_buffer(261)
        fs_buf = ctypes.create_unicode_buffer(261)
        vol_ok = bool(
            kernel32.GetVolumeInformationW(
                mount,
                label_buf,
                len(label_buf),
                None,
                None,
                None,
                fs_buf,
                len(fs_buf),
            )
        )
        filesystem = fs_buf.value if vol_ok and fs_buf.value else None
        volume_label = label_buf.value if vol_ok and label_buf.value else None
        vol_error: str | None = None
        if not vol_ok:
            err_code = ctypes.get_last_error()
            vol_error = f"GetVolumeInformationW failed (WinError {err_code})"

        try:
            usage = shutil.disk_usage(mount)
            total_bytes: int | None = usage.total
            used_bytes: int | None = usage.used
            free_bytes: int | None = usage.free
            usage_error: str | None = None
        except OSError as exc:
            total_bytes = used_bytes = free_bytes = None
            usage_error = str(exc)

        errors = [e for e in (usage_error, vol_error) if e is not None]
        combined_error = "; ".join(errors) if errors else None
        return DriveInfo(
            mount=mount,
            drive_type=drive_type,
            filesystem=filesystem,
            volume_label=volume_label,
            total_bytes=total_bytes,
            used_bytes=used_bytes,
            free_bytes=free_bytes,
            error=combined_error,
        )
    finally:
        if mode_changed:
            kernel32.SetThreadErrorMode(prev_mode.value, None)


def list_drives() -> list[DriveInfo]:
    """Return read-only info for every currently available logical drive."""
    if sys.platform == "win32":
        return [_win32_probe_drive(mount) for mount in _win32_drive_letters()]
    return _posix_root_drive()  # type: ignore[unreachable]  # non-Windows fallback


def _posix_root_drive() -> list[DriveInfo]:
    try:
        usage = shutil.disk_usage("/")
        return [
            DriveInfo(
                mount="/",
                drive_type="fixed",
                filesystem=None,
                volume_label=None,
                total_bytes=usage.total,
                used_bytes=usage.used,
                free_bytes=usage.free,
            )
        ]
    except OSError as exc:
        return [
            DriveInfo(
                mount="/",
                drive_type="unknown",
                filesystem=None,
                volume_label=None,
                total_bytes=None,
                used_bytes=None,
                free_bytes=None,
                error=str(exc),
            )
        ]
