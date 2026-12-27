"""Command-line interface for Offload (Milestone 1: read-only only)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from offload.drives import DriveInfo, format_bytes, list_drives
from offload.scanner import ScanResult, scan_path


def sanitize_text(text: str) -> str:
    """Escape control and Unicode bidi characters from untrusted file/folder names."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if (
            code < 0x20
            or 0x7F <= code <= 0x9F
            or code in (0x061C, 0x200E, 0x200F, 0x2028, 0x2029)
            or 0x202A <= code <= 0x202E
            or 0x2066 <= code <= 0x2069
        ):
            out.append(f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _print_drives_table(drives: list[DriveInfo]) -> None:
    if not drives:
        print("No drives found.")
        return

    header = f"{'Drive':<7} {'Type':<10} {'FS':<8} {'Total':>12} {'Used':>12} {'Free':>12}  Note"
    print(header)
    print("-" * len(header))
    for d in drives:
        fs = sanitize_text(d.filesystem or "-")
        note = sanitize_text(d.error or d.volume_label or "")
        print(
            f"{sanitize_text(d.mount):<7} "
            f"{d.drive_type:<10} "
            f"{fs:<8} "
            f"{format_bytes(d.total_bytes):>12} "
            f"{format_bytes(d.used_bytes):>12} "
            f"{format_bytes(d.free_bytes):>12}  "
            f"{note}"
        )


def _print_scan_report(result: ScanResult, top: int) -> None:
    print(f"Scan root:         {sanitize_text(result.root)}")
    print(f"Root risk label:   {result.root_risk_label}")
    print(f"Elapsed:           {result.elapsed_seconds:.2f} s")
    print(f"Files / folders:   {result.file_count:,} / {result.dir_count:,}")
    print(f"Unique bytes:      {format_bytes(result.unique_bytes)} ({result.unique_bytes:,} B)")
    print(f"Logical bytes:     {format_bytes(result.logical_bytes)} ({result.logical_bytes:,} B)")
    print(f"Local bytes:       {format_bytes(result.local_bytes)} ({result.local_bytes:,} B)")
    print(
        f"Cloud placeholders: {result.cloud_placeholder_count:,} "
        f"({format_bytes(result.cloud_placeholder_bytes)})"
    )
    print(
        f"Skipped links:     junctions={result.junction_count:,}, "
        f"symlinks={result.symlink_count:,}, other={result.other_reparse_count:,}"
    )
    hl_mode = "on" if result.check_hardlinks else "off"
    print(
        f"Hard-link dupes:   {result.hardlink_duplicate_count:,} "
        f"(deduped {format_bytes(result.hardlink_saved_bytes)}, check={hl_mode})"
    )
    trunc = " (sample truncated)" if result.errors_truncated else ""
    print(f"Access errors:     {result.error_count:,}{trunc}")

    print()
    shown = len(result.top_folders)
    print(f"Largest {shown} subfolder(s) (requested top {top}, unique bytes):")
    if not result.top_folders:
        print("  (none)")
        return
    print(f"  {'Unique':>12}  {'Files':>9}  {'Risk Label':<30}  Path")
    print(f"  {'-' * 12}  {'-' * 9}  {'-' * 30}  {'-' * 40}")
    for folder in result.top_folders:
        print(
            f"  {format_bytes(folder.unique_bytes):>12}  "
            f"{folder.file_count:>9,}  "
            f"{folder.risk_label:<30}  "
            f"{sanitize_text(folder.path)}"
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="offload",
        description="Read-only Windows disk inspector (Milestone 1).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    drives_cmd = sub.add_parser("drives", help="List mounted drives and space usage.")
    drives_cmd.add_argument("--json", action="store_true", help="Emit JSON output.")

    scan_cmd = sub.add_parser("scan", help="Scan a path read-only and list largest folders.")
    scan_cmd.add_argument("path", help="Directory or drive root to scan.")
    scan_cmd.add_argument(
        "--top",
        type=int,
        default=20,
        help="Number of largest subfolders to list (default: 20).",
    )
    scan_cmd.add_argument(
        "--no-hardlinks",
        action="store_true",
        help="Skip per-file os.lstat hard-link deduplication.",
    )
    scan_cmd.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "drives":
        drives = list_drives()
        if args.json:
            print(json.dumps([d.to_dict() for d in drives], indent=2))
        else:
            _print_drives_table(drives)
        return 0

    if args.command == "scan":
        if args.top < 0:
            print("Error: --top must be >= 0", file=sys.stderr)
            return 2
        try:
            result = scan_path(
                args.path,
                top=args.top,
                check_hardlinks=not args.no_hardlinks,
            )
        except OSError as exc:
            print(f"Error: {sanitize_text(str(exc))}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            _print_scan_report(result, top=args.top)
        return 0

    parser.print_help(sys.stderr)
    return 2
