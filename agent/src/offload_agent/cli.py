"""Command-line interface for Offload Milestone 3 optional agent explainer."""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Sequence
from dataclasses import asdict

from offload_agent.core import (
    ExplanationResult,
    explain_report,
    fetch_recommend,
    find_offload_binary,
    format_bytes,
    sanitize_untrusted,
)
from offload_agent.kb import KnowledgeBase
from offload_agent.ollama import (
    DEFAULT_MODEL,
    DEFAULT_OLLAMA_URL,
    LoopbackViolationError,
    OllamaClient,
    validate_loopback_url,
)


def _add_llm_and_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--no-hardlinks",
        action="store_true",
        help="Skip per-file hard-link deduplication during Rust scan.",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Disable optional local Ollama explanation and use deterministic output only.",
    )
    parser.add_argument(
        "--ollama-url",
        default=DEFAULT_OLLAMA_URL,
        help=f"Loopback-only Ollama base URL (default: {DEFAULT_OLLAMA_URL}).",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"Ollama model name to use when available (default: {DEFAULT_MODEL}).",
    )
    parser.add_argument(
        "--offload-bin",
        default=None,
        help="Optional path to the Rust offload executable.",
    )
    parser.add_argument(
        "--timeout",
        default=None,
        help="Timeout in seconds for offload scans and Ollama requests (must be finite and > 0).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="offload_agent",
        description="Read-only deterministic explainer and local FTS5 knowledge base for Offload.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    explain_parser = subparsers.add_parser(
        "explain",
        help="Scan a path read-only with offload and explain findings.",
    )
    explain_parser.add_argument("path", help="Directory or drive root to scan read-only.")
    explain_parser.add_argument(
        "--question",
        default=None,
        help="Optional user question to guide knowledge-card lookup and local explanation.",
    )
    explain_parser.add_argument(
        "--top",
        type=int,
        default=20,
        help="Maximum number of recommendations to include (default: 20).",
    )
    explain_parser.add_argument(
        "--all",
        action="store_true",
        help="Include official-method and do-not-touch items in recommendations.",
    )
    _add_llm_and_scan_options(explain_parser)

    ask_parser = subparsers.add_parser(
        "ask",
        help="Answer a storage question using the local KB and optional scan/Ollama.",
    )
    ask_parser.add_argument("question", help="Question about Offload rules or disk findings.")
    ask_parser.add_argument(
        "--path",
        default=None,
        help="Optional directory or drive root to scan read-only for context.",
    )
    ask_parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Maximum number of recommendations when --path is given (default: 10).",
    )
    ask_parser.add_argument(
        "--all",
        action="store_true",
        help="Include official-method and do-not-touch items in recommendations.",
    )
    _add_llm_and_scan_options(ask_parser)

    kb_parser = subparsers.add_parser(
        "kb",
        help="Query the curated local SQLite FTS5 knowledge base.",
    )
    kb_subparsers = kb_parser.add_subparsers(dest="kb_command", required=True)
    kb_search = kb_subparsers.add_parser(
        "search",
        help="Search curated rule and concept cards.",
    )
    kb_search.add_argument("query", help="Search query text.")
    kb_search.add_argument(
        "--limit",
        type=int,
        default=5,
        help="Maximum number of matching cards to return (default: 5).",
    )
    kb_search.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )

    return parser


def _print_explanation_text(result: ExplanationResult) -> None:
    print("READ-ONLY EXPLANATION — deterministic rules are authoritative")
    print(result.deterministic_summary)

    if result.items:
        print("\nAuthoritative recommendations:")
        for idx, item in enumerate(result.items, start=1):
            safe_path = sanitize_untrusted(item.path)
            safe_method = sanitize_untrusted(item.method) if item.method else "none"
            safe_reason = sanitize_untrusted(item.reason)
            print(
                f"{idx}. {safe_path}\n"
                f"   risk_label: {item.risk_label} | rule_id: {item.rule_id} | "
                f"size: {format_bytes(item.unique_bytes)} ({item.unique_bytes} B)\n"
                f"   method: {safe_method}\n"
                f"   reason: {safe_reason}"
            )
            if item.kb_summary:
                print(f"   kb_summary: {sanitize_untrusted(item.kb_summary, max_len=400)}")
            if item.kb_catch:
                print(f"   kb_catch: {sanitize_untrusted(item.kb_catch, max_len=400)}")

    displayed_rule_ids = {item.rule_id for item in result.items if item.rule_id}
    trailing_cards = [
        card
        for card in result.kb_cards
        if card.rule_id is None or card.rule_id not in displayed_rule_ids
    ]
    if trailing_cards:
        print("\nRelevant knowledge cards:")
        for card in trailing_cards:
            print(
                f"- [{card.card_id}] {card.title}\n"
                f"  summary: {card.summary}\n"
                f"  catch: {card.catch}\n"
                f"  official_method: {card.official_method}"
            )

    print(f"\nLLM status: {result.llm_status}")
    if result.llm_used and result.ai_explanation:
        print("\nAI-assisted explanation:")
        print(result.ai_explanation)
        if result.ai_selected_rule_ids:
            print(f"AI selected rule IDs: {', '.join(result.ai_selected_rule_ids)}")


def _empty_report() -> dict[str, object]:
    return {
        "scan_root": "(knowledge-base only)",
        "dry_run": True,
        "suggested_target_drive": None,
        "suggested_target_free_bytes": None,
        "usually_safe_bytes": 0,
        "safe_with_catch_bytes": 0,
        "official_method_bytes": 0,
        "protected_bytes": 0,
        "recommendations": [],
    }


def _run_explain_or_ask(args: argparse.Namespace) -> int:
    # Always validate --ollama-url strictly, even when --no-llm is set.
    validated_url = validate_loopback_url(args.ollama_url)
    timeout = _parse_timeout(args.timeout)
    use_llm = not bool(args.no_llm)
    ollama_client = (
        OllamaClient(
            base_url=validated_url,
            model=args.model,
            timeout_seconds=timeout if timeout is not None else 30.0,
        )
        if use_llm
        else None
    )
    scan_timeout = timeout if timeout is not None else 300.0

    if args.command == "explain":
        binary = find_offload_binary(args.offload_bin)
        report = fetch_recommend(
            binary=binary,
            path=args.path,
            top=args.top,
            no_hardlinks=bool(args.no_hardlinks),
            show_all=bool(args.all),
            timeout_seconds=scan_timeout,
        )
        question: str | None = args.question
    else:
        question = args.question
        if args.path is not None:
            binary = find_offload_binary(args.offload_bin)
            report = fetch_recommend(
                binary=binary,
                path=args.path,
                top=args.top,
                no_hardlinks=bool(args.no_hardlinks),
                show_all=bool(args.all),
                timeout_seconds=scan_timeout,
            )
        else:
            report = _empty_report()

    with KnowledgeBase() as kb:
        result = explain_report(
            report=report,
            kb=kb,
            question=question,
            ollama_client=ollama_client,
            use_llm=use_llm,
        )

    if args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        _print_explanation_text(result)
    return 0


def _parse_timeout(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        timeout = float(value)
    except ValueError:
        raise ValueError("--timeout must be a positive finite number of seconds.") from None
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("--timeout must be a positive finite number of seconds.")
    return timeout


def _run_kb_search(args: argparse.Namespace) -> int:
    with KnowledgeBase() as kb:
        cards = kb.search(args.query, limit=args.limit)

    if args.json:
        payload = {
            "query": sanitize_untrusted(args.query),
            "cards": [asdict(card) for card in cards],
        }
        print(json.dumps(payload, indent=2))
    else:
        if not cards:
            print("No matching knowledge cards found.")
        else:
            for card in cards:
                print(
                    f"[{card.card_id}] {card.title} (rule_id={card.rule_id or 'none'})\n"
                    f"  summary: {card.summary}\n"
                    f"  catch: {card.catch}\n"
                    f"  official_method: {card.official_method}"
                )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for ``python -m offload_agent``."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.command == "kb" and args.kb_command == "search":
            return _run_kb_search(args)
        if args.command in ("explain", "ask"):
            return _run_explain_or_ask(args)
    except LoopbackViolationError as exc:
        print(f"Security error: {sanitize_untrusted(str(exc), max_len=400)}", file=sys.stderr)
        return 2
    except (FileNotFoundError, RuntimeError, OSError, ValueError) as exc:
        print(f"Error: {sanitize_untrusted(str(exc), max_len=400)}", file=sys.stderr)
        return 1

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
