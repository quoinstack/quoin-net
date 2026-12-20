"""Forwarded-header resolution behind trusted peers.

The core answers one question: given the direct peer, the forwarded chain and
the configured trusted ranges, which client address and scheme may be
believed? It never reads a request object; callers pass header text and an
already-compiled matcher.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from quoin_net.addresses import TrustedNetworks, parse_ip
from quoin_net.hosts import parse_host


class InvalidHopPolicy(StrEnum):
    """How an unparseable ``X-Forwarded-For`` hop is handled.

    ``PEER`` makes the whole header unusable and keeps the direct peer
    (Dispatch's poison-the-header rule). ``HOP`` treats the first bad hop
    walking right to left as the client boundary (Ampy3, mcp-gateway and
    Plogger).
    """

    PEER = "peer"
    HOP = "hop"


class HopFormat(StrEnum):
    """How one forwarded hop is parsed.

    ``IP`` requires a bare IP address. ``HOST_PORT`` accepts a bracket-aware
    ``host[:port]`` and matches trust on the host, preserving the port for the
    caller (Plogger's ASGI adapter).
    """

    IP = "ip"
    HOST_PORT = "host-port"


class SchemePolicy(StrEnum):
    """Which ``X-Forwarded-Proto`` entry applies.

    ``FIRST`` uses the first entry (Dispatch and Plogger). ``ALIGNED`` uses
    the entry at the first untrusted hop, clamped to the available entries
    (Ampy3).
    """

    FIRST = "first"
    ALIGNED = "aligned"


@dataclass(frozen=True, slots=True)
class ResolvedRequest:
    """Result of forwarded-header resolution.

    ``client_ip``/``client_port`` are the believed client endpoint (port only
    when a ``HOST_PORT`` hop carried one). ``scheme`` is normalized to
    ``http`` or ``https``; ``None`` means no trustworthy forwarded scheme.
    ``trusted_peer`` records whether the direct peer matched the matcher.
    """

    client_ip: str | None
    client_port: int | None
    scheme: str | None
    trusted_peer: bool


def _split(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


def is_trusted_peer(peer: str | None, trusted: TrustedNetworks) -> bool:
    """Return whether the direct peer parses and matches a trusted entry."""
    address = parse_ip(peer)
    return address is not None and trusted.trusts(address)


def _first_untrusted_index(hops: list[str], trusted: TrustedNetworks) -> int | None:
    for index in range(len(hops) - 1, -1, -1):
        address = parse_ip(hops[index])
        if address is None or not trusted.trusts(address):
            return index
    return None


def _resolve_client(
    peer: str | None,
    forwarded_for: str | None,
    trusted: TrustedNetworks,
    invalid_hop: InvalidHopPolicy,
    hop_format: HopFormat,
) -> tuple[str | None, int | None]:
    if peer is None or not peer.strip():
        return None, None
    peer_address = parse_ip(peer)
    peer_text = str(peer_address) if peer_address is not None else peer.strip()
    if peer_address is None or not trusted.trusts(peer_address):
        return peer_text, None
    hops = _split(forwarded_for)
    if not hops:
        return peer_text, None

    if invalid_hop is InvalidHopPolicy.PEER:
        # Dispatch parses every entry before walking: one bad hop anywhere
        # poisons the header, even left of the first untrusted hop.
        for raw in hops:
            if hop_format is HopFormat.HOST_PORT:
                parsed = parse_host(raw)
                valid = parsed is not None and parse_ip(parsed.host) is not None
            else:
                valid = parse_ip(raw) is not None
            if not valid:
                return peer_text, None

    leftmost_ip: str | None = None
    leftmost_host: str | None = None
    leftmost_port: int | None = None
    for raw in reversed(hops):
        if hop_format is HopFormat.HOST_PORT:
            parsed = parse_host(raw)
            if parsed is None:
                return raw, None
            leftmost_host, leftmost_port = parsed.host, parsed.port
            address = parse_ip(parsed.host)
            if address is None or not trusted.trusts(address):
                return parsed.host, parsed.port
            continue
        address = parse_ip(raw)
        if address is None:
            return raw, None
        leftmost_ip = str(address)
        if not trusted.trusts(address):
            return leftmost_ip, None

    if hop_format is HopFormat.HOST_PORT:
        return leftmost_host, leftmost_port
    return leftmost_ip, None


def resolve_client(
    peer: str | None,
    forwarded_for: str | None,
    trusted: TrustedNetworks,
    *,
    invalid_hop: InvalidHopPolicy = InvalidHopPolicy.PEER,
    hop_format: HopFormat = HopFormat.IP,
) -> str | None:
    """Resolve only the client address half of :func:`resolve`."""
    client_ip, _ = _resolve_client(peer, forwarded_for, trusted, invalid_hop, hop_format)
    return client_ip


def _normalize_scheme(value: str) -> str | None:
    scheme = value.strip().lower()
    if scheme in ("http", "ws"):
        return "http"
    if scheme in ("https", "wss"):
        return "https"
    return None


def resolve_scheme(
    peer: str | None,
    forwarded_proto: str | None,
    trusted: TrustedNetworks,
    *,
    forwarded_for: str | None = None,
    scheme_policy: SchemePolicy = SchemePolicy.FIRST,
) -> str | None:
    """Resolve the forwarded scheme, or ``None`` when it may not be trusted.

    The scheme is honoured only when the direct peer is trusted. With
    :attr:`SchemePolicy.ALIGNED` and a forwarded chain, the protocol entry at
    the first untrusted hop is used (clamped); otherwise the first entry is.
    ``ws``/``wss`` normalize to ``http``/``https`` and unknown values yield
    ``None``.
    """
    if not is_trusted_peer(peer, trusted):
        return None
    protos = _split(forwarded_proto)
    if not protos:
        return None
    index = 0
    if scheme_policy is SchemePolicy.ALIGNED and forwarded_for:
        hops = _split(forwarded_for)
        if hops:
            found = _first_untrusted_index(hops, trusted)
            index = 0 if found is None else found
    return _normalize_scheme(protos[min(index, len(protos) - 1)])


def resolve(
    peer: str | None,
    forwarded_for: str | None,
    forwarded_proto: str | None,
    trusted: TrustedNetworks,
    *,
    invalid_hop: InvalidHopPolicy = InvalidHopPolicy.PEER,
    hop_format: HopFormat = HopFormat.IP,
    scheme_policy: SchemePolicy = SchemePolicy.FIRST,
) -> ResolvedRequest:
    """Resolve the believed client endpoint and scheme in one pass."""
    client_ip, client_port = _resolve_client(peer, forwarded_for, trusted, invalid_hop, hop_format)
    scheme = resolve_scheme(
        peer,
        forwarded_proto,
        trusted,
        forwarded_for=forwarded_for,
        scheme_policy=scheme_policy,
    )
    return ResolvedRequest(
        client_ip=client_ip,
        client_port=client_port,
        scheme=scheme,
        trusted_peer=is_trusted_peer(peer, trusted),
    )


__all__ = [
    "HopFormat",
    "InvalidHopPolicy",
    "ResolvedRequest",
    "SchemePolicy",
    "is_trusted_peer",
    "resolve",
    "resolve_client",
    "resolve_scheme",
]
