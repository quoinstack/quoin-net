"""Bracket-aware Host parsing and Origin matching.

Host headers are not URLs and IPv6 literals are bracketed, so the naive
``split(":")`` is wrong for ``[::1]:8000``. The helpers here parse a Host
value without a framework, reproduce the safe-Host predicate the apps share
for CSP, and normalize origins with default-port handling before comparing.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

_HOST_HEADER = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,255}$")
_DEFAULT_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443}
_SCHEME_ALIASES = {"http": "http", "ws": "http", "https": "https", "wss": "https"}


def _normalize_scheme(value: str) -> str | None:
    return _SCHEME_ALIASES.get(value.strip().lower())


@dataclass(frozen=True, slots=True)
class HostPort:
    """A parsed Host value: lower-cased host text and an optional port."""

    host: str
    port: int | None


def _parse_port(value: str) -> int | None:
    if not value.isdigit():
        return None
    port = int(value)
    return port if 0 <= port <= 65535 else None


def host_header_is_safe(value: str | None) -> bool:
    """Return whether a Host value may be echoed into a security policy.

    This is the shared predicate the apps use before naming the host in a
    CSP ``connect-src`` (letters, digits, dot, dash, colon and brackets,
    1-255 characters). It is a syntax check, not a trust decision.
    """
    if not value:
        return False
    return _HOST_HEADER.fullmatch(value) is not None


def parse_host(value: str | None) -> HostPort | None:
    """Parse a Host header into host and port, IPv6-bracket aware.

    ``[::1]:8000`` -> ``("::1", 8000)``; ``[::1]`` -> ``("::1", None)``;
    ``example.com:8000`` -> ``("example.com", 8000)``; a bare IPv6 literal
    without brackets is kept whole because it has no unambiguous port. An
    invalid port suffix is dropped while the host is kept; a malformed
    bracketed value returns ``None``.
    """
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return None
        host = text[1:end]
        if not host:
            return None
        remainder = text[end + 1 :]
        if not remainder:
            return HostPort(host.lower(), None)
        if not remainder.startswith(":"):
            return None
        return HostPort(host.lower(), _parse_port(remainder[1:]))
    if text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
        if not host:
            return None
        return HostPort(host.lower(), _parse_port(port_text))
    return HostPort(text.lower(), None)


def _match_pattern(value: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return value == suffix[1:] or value.endswith(suffix)
    return value == pattern


def _allowed_without_port(entry: str) -> str:
    if entry.startswith("[") and entry.endswith("]"):
        return entry[1:-1]
    return entry


def host_matches(host: str | None, allowed: Iterable[str]) -> bool:
    """Match a Host header against exact or ``*.`` wildcard entries.

    Both the raw value and its port-stripped form are compared, so
    ``localhost`` matches ``localhost:8000``, and ``[::1]`` matches
    ``[::1]:8000`` while a port-carrying entry stays port-specific.
    """
    if not host:
        return False
    request = host.strip().lower()
    parsed = parse_host(request)
    request_without_port = parsed.host if parsed is not None else request
    for entry in allowed:
        pattern = str(entry).strip().lower()
        if not pattern:
            continue
        if _match_pattern(request, pattern):
            return True
        if _match_pattern(request_without_port, _allowed_without_port(pattern)):
            return True
    return False


def origin_tuple(value: str | None) -> tuple[str, str, int] | None:
    """Normalize an origin or URL to ``(scheme, host, effective port)``.

    ``ws``/``wss`` normalize to ``http``/``https``, the host is lower-cased
    and a missing port becomes 80 or 443. Invalid, relative or non-web values
    return ``None``.
    """
    if not value:
        return None
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    scheme = _normalize_scheme(parsed.scheme)
    host = (parsed.hostname or "").lower()
    if scheme is None or not host:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def origin_matches(
    origin: str | None,
    host: str | None,
    *,
    default_ports: bool = True,
    allow_missing: bool = False,
) -> bool:
    """Return whether an Origin header is same-origin with a Host header.

    With ``default_ports=True`` (Dispatch) the Origin's scheme picks the
    default port and `Host: example.com` matches
    `Origin: http://example.com`; the Origin scheme itself is not compared
    because TLS may terminate at a proxy. With ``default_ports=False``
    (Plogger) the Origin netloc must equal the Host text exactly. A missing
    Origin is rejected unless ``allow_missing=True``, which represents
    non-browser clients.
    """
    if not origin:
        return allow_missing
    if not host:
        return False
    if default_ports:
        try:
            parsed_origin = urlsplit(origin)
            if parsed_origin.scheme not in _DEFAULT_PORTS or not parsed_origin.hostname:
                return False
            if parsed_origin.username is not None or parsed_origin.password is not None:
                return False
            default_port = _DEFAULT_PORTS[parsed_origin.scheme]
            origin_port = parsed_origin.port if parsed_origin.port is not None else default_port
            parsed_host = urlsplit(f"//{host}")
            if not parsed_host.hostname:
                return False
            if parsed_host.username is not None or parsed_host.password is not None:
                return False
            host_port = parsed_host.port if parsed_host.port is not None else default_port
        except ValueError:
            return False
        return (parsed_origin.hostname.lower(), origin_port) == (
            parsed_host.hostname.lower(),
            host_port,
        )
    try:
        parsed_origin = urlsplit(origin)
        netloc = parsed_origin.netloc
    except ValueError:
        return False
    if parsed_origin.username is not None or parsed_origin.password is not None:
        return False
    if "@" in host:
        return False
    return bool(netloc) and netloc.lower() == host.strip().lower()


def origin_allowed(
    origin: str | None,
    allowed: Iterable[str],
    *,
    allow_missing: bool = True,
) -> bool:
    """Return whether an Origin is in an exact allowlist after normalization.

    Entries are compared as normalized ``(scheme, host, port)`` tuples, so a
    configured ``https://example.com`` also matches an Origin written with an
    explicit `:443`. No wildcard is supported: an Origin allowlist is exact
    by nature.
    """
    if not origin:
        return allow_missing
    normalized = origin_tuple(origin)
    if normalized is None:
        return False
    return any(origin_tuple(str(entry)) == normalized for entry in allowed)


__all__ = [
    "HostPort",
    "host_header_is_safe",
    "host_matches",
    "origin_allowed",
    "origin_matches",
    "origin_tuple",
    "parse_host",
]
