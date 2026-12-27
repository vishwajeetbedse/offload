"""Read-only iterative filesystem scanner with Windows edge-case handling."""

from __future__ import annotations

import os
import stat
import sys
import time
from dataclasses import asdict, dataclass
from typing import Any

from offload.rules import RiskLabel, classify_path

# Windows file attribute flags (winnt.h)
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

_CLOUD_PLACEHOLDER_MASK = (
    FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)

# Windows reparse tags (winnt.h)
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003  # NTFS junction or volume mount point
IO_REPARSE_TAG_SYMLINK = 0xA000000C  # Symbolic link
# Cloud Files API placeholder tags share pattern 0x9000x01A (e.g. 0x9000001A, 0x9000101A, ...)
_IO_REPARSE_TAG_CLOUD_MASK = 0xFFFF0FFF
_IO_REPARSE_TAG_CLOUD = 0x9000001A

_EXTENDED_PREFIX = "\\\\?\\"
_EXTENDED_UNC_PREFIX = "\\\\?\\UNC\\"
_DEVICE_PREFIX = "\\\\.\\"


@dataclass(frozen=True, slots=True)
class ScanError:
    """Structured error recorded when an entry or directory cannot be read."""

    path: str
    errno: int | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class FolderSummary:
    """Inclusive size summary for a scanned folder."""

    path: str
    logical_bytes: int
    unique_bytes: int
    file_count: int
    risk_label: RiskLabel
    rule_id: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Result of a read-only directory or drive scan."""

    root: str
    elapsed_seconds: float
    check_hardlinks: bool
    file_count: int
    dir_count: int
    logical_bytes: int
    unique_bytes: int
    local_bytes: int
    cloud_placeholder_count: int
    cloud_placeholder_bytes: int
    junction_count: int
    symlink_count: int
    other_reparse_count: int
    hardlink_duplicate_count: int
    hardlink_saved_bytes: int
    error_count: int
    errors_truncated: bool
    errors: list[ScanError]
    root_risk_label: RiskLabel
    root_rule_id: str | None
    top_folders: list[FolderSummary]

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "check_hardlinks": self.check_hardlinks,
            "file_count": self.file_count,
            "dir_count": self.dir_count,
            "logical_bytes": self.logical_bytes,
            "unique_bytes": self.unique_bytes,
            "local_bytes": self.local_bytes,
            "cloud_placeholder_count": self.cloud_placeholder_count,
            "cloud_placeholder_bytes": self.cloud_placeholder_bytes,
            "junction_count": self.junction_count,
            "symlink_count": self.symlink_count,
            "other_reparse_count": self.other_reparse_count,
            "hardlink_duplicate_count": self.hardlink_duplicate_count,
            "hardlink_saved_bytes": self.hardlink_saved_bytes,
            "error_count": self.error_count,
            "errors_truncated": self.errors_truncated,
            "errors": [e.to_dict() for e in self.errors],
            "root_risk_label": self.root_risk_label,
            "root_rule_id": self.root_rule_id,
            "top_folders": [f.to_dict() for f in self.top_folders],
        }


def to_extended_path(path: str) -> str:
    """Apply Windows extended-length prefix (`\\\\?\\`) to support paths > 260 chars."""
    if sys.platform != "win32":
        return os.path.abspath(path)
    if path.startswith(_DEVICE_PREFIX):
        return path
    stripped = strip_extended_path(path)
    abs_path = os.path.abspath(stripped)
    if abs_path.lower().startswith(_EXTENDED_PREFIX):
        return abs_path
    if abs_path.startswith("\\\\"):
        return _EXTENDED_UNC_PREFIX + abs_path[2:]
    return _EXTENDED_PREFIX + abs_path


def strip_extended_path(path: str) -> str:
    """Remove Windows extended-length prefix for readable display and rule matching."""
    lower = path.lower()
    if lower.startswith(_EXTENDED_UNC_PREFIX.lower()):
        return "\\\\" + path[len(_EXTENDED_UNC_PREFIX) :]
    if lower.startswith(_EXTENDED_PREFIX):
        return path[len(_EXTENDED_PREFIX) :]
    return path


def is_cloud_placeholder(st_file_attributes: int) -> bool:
    """Return True if Windows file attributes indicate non-local/cloud-only content."""
    return bool(st_file_attributes & _CLOUD_PLACEHOLDER_MASK)


def is_cloud_reparse_tag(st_reparse_tag: int) -> bool:
    """Return True for Windows Cloud Files API reparse tags (OneDrive Files On-Demand)."""
    return (st_reparse_tag & _IO_REPARSE_TAG_CLOUD_MASK) == _IO_REPARSE_TAG_CLOUD


def classify_reparse(st_file_attributes: int, st_reparse_tag: int) -> str | None:
    """Classify a reparse point from stat attributes without following it."""
    if not (st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT):
        return None
    if st_reparse_tag == IO_REPARSE_TAG_MOUNT_POINT:
        return "junction"
    if st_reparse_tag == IO_REPARSE_TAG_SYMLINK:
        return "symlink"
    if is_cloud_reparse_tag(st_reparse_tag):
        return "cloud"
    return "reparse_point"


def _stat_attrs(st: os.stat_result) -> tuple[int, int]:
    attrs = int(getattr(st, "st_file_attributes", 0))
    tag = int(getattr(st, "st_reparse_tag", 0))
    return attrs, tag


def _is_entry_reparse(entry: os.DirEntry[str], attrs: int, tag: int) -> str | None:
    kind = classify_reparse(attrs, tag)
    if kind is not None:
        return kind
    # POSIX fallback for unit tests running outside Windows.
    if entry.is_symlink():
        return "symlink"
    return None


def scan_path(
    root: str,
    *,
    top: int = 20,
    check_hardlinks: bool = True,
    max_errors: int = 1000,
) -> ScanResult:
    """Scan a directory or drive strictly read-only.

    Never opens file contents, never follows junctions or symlinks, handles
    long paths via ``\\\\?\\`` on Windows, flags cloud placeholders without
    hydrating them, deduplicates hard links by ``(st_dev, st_ino)``, and
    records access errors without aborting.
    """
    if top < 0:
        raise ValueError("top must be >= 0")

    start = time.perf_counter()
    root_ext = to_extended_path(root)
    root_display = strip_extended_path(root_ext)

    root_st = os.stat(root_ext)
    if not stat.S_ISDIR(root_st.st_mode):
        raise NotADirectoryError(f"Path is not a directory: {root_display}")

    # Iterative DFS preserving discovery order so we can roll up inclusive totals in O(dirs).
    stack: list[str] = [root_ext]
    parent_of: dict[str, str | None] = {root_ext: None}
    dir_order: list[str] = []
    own_logical: dict[str, int] = {}
    own_unique: dict[str, int] = {}
    own_files: dict[str, int] = {}

    seen_hardlinks: set[tuple[int, int]] = set()
    errors: list[ScanError] = []
    error_count = 0

    file_count = 0
    dir_count = 0
    total_logical = 0
    total_unique = 0
    local_bytes = 0
    cloud_placeholder_count = 0
    cloud_placeholder_bytes = 0
    junction_count = 0
    symlink_count = 0
    other_reparse_count = 0
    hardlink_duplicate_count = 0
    hardlink_saved_bytes = 0

    def record_error(err_path: str, exc: OSError) -> None:
        nonlocal error_count
        error_count += 1
        if len(errors) < max_errors:
            errors.append(
                ScanError(
                    path=strip_extended_path(err_path),
                    errno=exc.errno,
                    message=exc.strerror or str(exc),
                )
            )

    while stack:
        current_dir = stack.pop()
        dir_order.append(current_dir)
        dir_count += 1
        local_logical = 0
        local_unique = 0
        local_files = 0

        try:
            with os.scandir(current_dir) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        record_error(entry.path, exc)
                        continue

                    attrs, tag = _stat_attrs(st)
                    reparse_kind = _is_entry_reparse(entry, attrs, tag)
                    is_cloud_reparse = reparse_kind == "cloud"
                    if reparse_kind is not None and not is_cloud_reparse:
                        if reparse_kind == "junction":
                            junction_count += 1
                        elif reparse_kind == "symlink":
                            symlink_count += 1
                        else:
                            other_reparse_count += 1
                        continue

                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError as exc:
                        record_error(entry.path, exc)
                        continue

                    if is_dir:
                        parent_of[entry.path] = current_dir
                        stack.append(entry.path)
                        continue

                    size = int(st.st_size)
                    file_count += 1
                    local_files += 1
                    local_logical += size
                    total_logical += size

                    # Check cloud placeholder flags BEFORE any extra os.lstat call
                    # so stubs are never touched beyond cached directory metadata.
                    if is_cloud_placeholder(attrs):
                        cloud_placeholder_count += 1
                        cloud_placeholder_bytes += size
                        local_unique += size
                        total_unique += size
                        continue

                    # Skip os.lstat on hydrated cloud reparse files to avoid any filter trigger.
                    is_duplicate = False
                    if check_hardlinks and not is_cloud_reparse:
                        nlink = int(getattr(st, "st_nlink", 0))
                        ino = int(getattr(st, "st_ino", 0))
                        dev = int(getattr(st, "st_dev", 0))
                        # On Windows, DirEntry.stat() returns st_ino=0 / st_nlink=0 from
                        # WIN32_FIND_DATA, so call metadata-only os.lstat() to inspect links.
                        if nlink == 0 or ino == 0:
                            try:
                                ls = os.lstat(entry.path)
                                nlink = int(getattr(ls, "st_nlink", 0))
                                ino = int(getattr(ls, "st_ino", 0))
                                dev = int(getattr(ls, "st_dev", 0))
                            except OSError as exc:
                                record_error(entry.path, exc)
                        if nlink > 1 and ino != 0:
                            key = (dev, ino)
                            if key in seen_hardlinks:
                                is_duplicate = True
                                hardlink_duplicate_count += 1
                                hardlink_saved_bytes += size
                            else:
                                seen_hardlinks.add(key)

                    if not is_duplicate:
                        local_unique += size
                        total_unique += size
                        local_bytes += size
        except OSError as exc:
            record_error(current_dir, exc)

        own_logical[current_dir] = local_logical
        own_unique[current_dir] = local_unique
        own_files[current_dir] = local_files

    # Roll up inclusive folder totals in reverse discovery order (children before parents).
    incl_logical = dict(own_logical)
    incl_unique = dict(own_unique)
    incl_files = dict(own_files)
    for d in reversed(dir_order):
        parent = parent_of.get(d)
        if parent is not None:
            incl_logical[parent] += incl_logical[d]
            incl_unique[parent] += incl_unique[d]
            incl_files[parent] += incl_files[d]

    subfolders = [d for d in dir_order if d != root_ext]
    subfolders.sort(key=lambda d: (incl_unique[d], incl_logical[d], d), reverse=True)

    top_folders: list[FolderSummary] = []
    for d in subfolders[:top]:
        display = strip_extended_path(d)
        cls = classify_path(display)
        top_folders.append(
            FolderSummary(
                path=display,
                logical_bytes=incl_logical[d],
                unique_bytes=incl_unique[d],
                file_count=incl_files[d],
                risk_label=cls.label,
                rule_id=cls.rule_id,
            )
        )

    root_cls = classify_path(root_display)
    elapsed = time.perf_counter() - start

    return ScanResult(
        root=root_display,
        elapsed_seconds=elapsed,
        check_hardlinks=check_hardlinks,
        file_count=file_count,
        dir_count=dir_count,
        logical_bytes=total_logical,
        unique_bytes=total_unique,
        local_bytes=local_bytes,
        cloud_placeholder_count=cloud_placeholder_count,
        cloud_placeholder_bytes=cloud_placeholder_bytes,
        junction_count=junction_count,
        symlink_count=symlink_count,
        other_reparse_count=other_reparse_count,
        hardlink_duplicate_count=hardlink_duplicate_count,
        hardlink_saved_bytes=hardlink_saved_bytes,
        error_count=error_count,
        errors_truncated=error_count > len(errors),
        errors=errors,
        root_risk_label=root_cls.label,
        root_rule_id=root_cls.rule_id,
        top_folders=top_folders,
    )
