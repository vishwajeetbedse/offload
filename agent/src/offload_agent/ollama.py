"""Loopback-only Ollama HTTP client for Offload Milestone 3.

Provides optional local natural-language explanations over the Ollama HTTP API
on loopback addresses only, using only the Python standard library.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import unicodedata
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING, NoReturn

if TYPE_CHECKING:
    from http.client import HTTPMessage
    from typing import IO

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "llama3.2"
_DEFAULT_PORT = 11434
_MAX_EXPLANATION_CHARS = 2000
_MAX_RESPONSE_BYTES = 262_144


class LoopbackViolationError(ValueError):
    """Raised when an Ollama URL or redirect targets a non-loopback destination."""


class OllamaUnavailableError(RuntimeError):
    """Raised when the local Ollama service cannot be reached or returns invalid output."""


@dataclass(frozen=True, slots=True)
class OllamaResponse:
    """Validated response returned by the local Ollama explainer."""

    text: str
    selected_rule_ids: tuple[str, ...]
    model: str


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTP redirect handler that blocks all redirects for loopback requests."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> NoReturn:
        raise LoopbackViolationError("Redirects are disabled for loopback Ollama requests.")

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
    ) -> NoReturn:
        close = getattr(fp, "close", None)
        if callable(close):
            close()
        raise LoopbackViolationError("Redirects are disabled for loopback Ollama requests.")

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


def _validate_ip_is_loopback(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    """Ensure an IP address is strictly loopback and not unspecified or IPv4-mapped."""
    if isinstance(ip, ipaddress.IPv6Address) and (
        ip.ipv4_mapped is not None or ip.scope_id is not None
    ):
        raise LoopbackViolationError(f"Non-loopback or disallowed IPv6 address: {ip}")
    if not ip.is_loopback or ip.is_unspecified:
        raise LoopbackViolationError(f"Ollama URL host must be loopback, got: {ip}")


def _format_ip_host(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Format a validated IPv4 or IPv6 address for an HTTP authority host."""
    return f"[{ip.compressed}]" if isinstance(ip, ipaddress.IPv6Address) else str(ip)


def validate_loopback_url(url: str) -> str:
    """Validate and normalize an Ollama base URL to a strict loopback HTTP origin."""
    if not url or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise LoopbackViolationError("Ollama URL must be a non-empty string without control chars.")

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise LoopbackViolationError(f"Invalid Ollama URL: {url}") from exc

    if parsed.scheme != "http":
        raise LoopbackViolationError(f"Ollama URL must use http scheme, got: {parsed.scheme!r}")

    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.query
        or parsed.fragment
        or "?" in url
        or "#" in url
    ):
        raise LoopbackViolationError("Ollama URL must not contain userinfo, query, or fragment.")

    if parsed.path not in ("", "/"):
        raise LoopbackViolationError(f"Ollama base URL must not contain a path: {parsed.path!r}")

    if parsed.netloc.endswith(":"):
        raise LoopbackViolationError("Ollama URL contains an empty port.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise LoopbackViolationError("Ollama URL contains an invalid port.") from exc

    if port is None:
        port = _DEFAULT_PORT
    if not (1 <= port <= 65535):
        raise LoopbackViolationError(f"Ollama URL port out of range (1..65535): {port}")

    host = parsed.hostname
    if not host:
        raise LoopbackViolationError("Ollama URL host must not be empty.")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if host != "localhost":
            raise LoopbackViolationError(
                f"Ollama URL host must be a loopback IP or 'localhost', got: {host!r}"
            ) from None
        try:
            addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise LoopbackViolationError(f"Failed to resolve localhost: {exc}") from exc
        if not addr_infos:
            raise LoopbackViolationError(
                "DNS resolution for localhost returned no addresses."
            ) from None
        resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for info in addr_infos:
            raw_addr = info[4][0]
            if not isinstance(raw_addr, str):
                raise LoopbackViolationError(
                    "Resolved localhost address is not a valid IP."
                ) from None
            try:
                resolved_ip = ipaddress.ip_address(raw_addr)
            except ValueError as exc:
                raise LoopbackViolationError(
                    f"Resolved localhost address is invalid: {raw_addr!r}"
                ) from exc
            _validate_ip_is_loopback(resolved_ip)
            resolved_ips.append(resolved_ip)
        chosen_ip = next(
            (addr for addr in resolved_ips if isinstance(addr, ipaddress.IPv4Address)),
            resolved_ips[0],
        )
        host_fmt = _format_ip_host(chosen_ip)
    else:
        _validate_ip_is_loopback(ip)
        host_fmt = _format_ip_host(ip)

    return f"http://{host_fmt}:{port}"


def validate_selected_rule_ids(
    raw_ids: object,
    allowed_rule_ids: frozenset[str],
) -> tuple[str, ...]:
    """Keep unique string rule IDs that exist in allowed_rule_ids, preserving order."""
    if not isinstance(raw_ids, list):
        return ()

    seen: set[str] = set()
    validated: list[str] = []
    for item in raw_ids:
        if not isinstance(item, str):
            continue
        if item not in allowed_rule_ids or item in seen:
            continue
        seen.add(item)
        validated.append(item)
    return tuple(validated)


def _sanitize_text(
    text: str,
    *,
    max_len: int = _MAX_EXPLANATION_CHARS,
    allow_newlines_tabs: bool = False,
) -> str:
    """Strip control, bidi, and line/paragraph separator chars and cap length."""
    cleaned = "".join(
        ch
        for ch in text
        if (allow_newlines_tabs and ch in ("\n", "\t"))
        or unicodedata.category(ch) not in ("Cc", "Cf", "Zl", "Zp")
    )
    return cleaned[:max_len]


class OllamaClient:
    """Loopback-only HTTP client for optional local Ollama explanations."""

    def __init__(
        self,
        base_url: str = DEFAULT_OLLAMA_URL,
        model: str = DEFAULT_MODEL,
        timeout_seconds: float = 30.0,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive.")
        self.base_url: str = validate_loopback_url(base_url)
        self.model: str = model
        self.timeout_seconds: float = timeout_seconds
        self._opener: urllib.request.OpenerDirector = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )

    def is_available(self, timeout_seconds: float = 1.0) -> bool:
        """Return True if the local Ollama service responds successfully on /api/tags."""
        try:
            validated_url = validate_loopback_url(self.base_url)
            request = urllib.request.Request(f"{validated_url}/api/tags", method="GET")
            response = self._opener.open(request, timeout=timeout_seconds)
            try:
                status = getattr(response, "status", 200)
                return isinstance(status, int) and 200 <= status < 300
            finally:
                close = getattr(response, "close", None)
                if callable(close):
                    close()
        except (LoopbackViolationError, OSError, http.client.HTTPException):
            return False

    def explain(
        self,
        system_prompt: str,
        user_prompt: str,
        allowed_rule_ids: frozenset[str],
    ) -> OllamaResponse:
        """Request a structured explanation from Ollama and validate selected rule IDs."""
        validated_url = validate_loopback_url(self.base_url)
        body = json.dumps(
            {
                "model": self.model,
                "system": system_prompt,
                "prompt": user_prompt,
                "stream": False,
                "format": "json",
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            f"{validated_url}/api/generate",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )

        try:
            response = self._opener.open(request, timeout=self.timeout_seconds)
            try:
                raw_bytes: object = response.read(_MAX_RESPONSE_BYTES + 1)
            finally:
                close = getattr(response, "close", None)
                if callable(close):
                    close()
            if not isinstance(raw_bytes, bytes):
                raise OllamaUnavailableError("Ollama returned non-bytes response body.")
            if len(raw_bytes) > _MAX_RESPONSE_BYTES:
                raise OllamaUnavailableError(
                    f"Ollama response exceeded {_MAX_RESPONSE_BYTES} bytes."
                )
            payload: object = json.loads(raw_bytes.decode("utf-8"))
        except LoopbackViolationError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise OllamaUnavailableError(f"Ollama request failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise OllamaUnavailableError("Ollama response payload must be a JSON object.")

        raw_model_response = payload.get("response")
        if not isinstance(raw_model_response, str):
            raise OllamaUnavailableError("Ollama response payload missing 'response' string.")

        raw_model_name = payload.get("model")
        sanitized_raw_model = (
            _sanitize_text(raw_model_name, max_len=120) if isinstance(raw_model_name, str) else ""
        )
        model_name = sanitized_raw_model or _sanitize_text(self.model, max_len=120)

        explanation_text = raw_model_response
        selected_rule_ids: tuple[str, ...] = ()
        try:
            parsed_inner: object = json.loads(raw_model_response)
        except json.JSONDecodeError:
            parsed_inner = None

        if isinstance(parsed_inner, dict):
            raw_explanation = parsed_inner.get("explanation")
            explanation_text = raw_explanation if isinstance(raw_explanation, str) else ""
            selected_rule_ids = validate_selected_rule_ids(
                parsed_inner.get("selected_rule_ids"),
                allowed_rule_ids,
            )

        return OllamaResponse(
            text=_sanitize_text(
                explanation_text,
                max_len=_MAX_EXPLANATION_CHARS,
                allow_newlines_tabs=True,
            ),
            selected_rule_ids=selected_rule_ids,
            model=model_name,
        )
