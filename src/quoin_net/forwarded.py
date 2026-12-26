"""Forwarded-header resolution behind trusted peers.

The core answers one question: given the direct peer, the forwarded chain and
the configured trusted ranges, which client address and scheme may be
believed? It never reads a request object; callers pass header text and an
already-compiled matcher.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from quoin_net.addresses import IpAddress, TrustedNetworks, parse_ip
from quoin_net.hosts import HostPort, _normalize_scheme, parse_host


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
    """How an ``X-Forwarded-Proto`` value is interpreted.

    ``WHOLE`` accepts a single scheme value only: a comma-joined header is
    ambiguous and yields no forwarded scheme. This reproduces Dispatch (which
    compares the whole header to ``https``) and Plogger (whose adapter
    requires the whole last line to be a known scheme). ``FIRST`` takes the
    first comma-separated entry (no current host adopts it; multi-value
    semantics are deferred). ``ALIGNED`` takes the entry at the first
    untrusted hop, clamped to the available entries (Ampy3).
    """

    WHOLE = "whole"
    FIRST = "first"
    ALIGNED = "aligned"


@dataclass(frozen=True, slots=True)
class ResolvedRequest:
    """Result of forwarded-header resolution.

    ``client_ip``/``client_port`` are the believed client endpoint.
    ``HOST_PORT`` resolution follows ASGI/Plogger and reports port 0 when a
    hop carried none; ``IP`` resolution leaves the port ``None``. ``scheme`` is normalized to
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


def _trusted_address(peer: str | None, trusted: TrustedNetworks) -> tuple[IpAddress | None, bool]:
    address = parse_ip(peer)
    return address, address is not None and trusted.trusts(address)


def is_trusted_peer(peer: str | None, trusted: TrustedNetworks) -> bool:
    """Return whether the direct peer parses and matches a trusted entry."""
    _, trusted_peer = _trusted_address(peer, trusted)
    return trusted_peer


def _first_untrusted_index(hops: list[str], trusted: TrustedNetworks) -> int | None:
    for index in range(len(hops) - 1, -1, -1):
        address = parse_ip(hops[index])
        if address is None or not trusted.trusts(address):
            return index
    return None


def _has_port_suffix(raw: str) -> bool:
    if raw.startswith("["):
        end = raw.find("]")
        return end >= 0 and raw[end + 1 :].startswith(":")
    return raw.count(":") == 1


def _parse_hop(raw: str) -> HostPort:
    """Parse one HOST_PORT hop the way Plogger's adapter does.

    An invalid port suffix does not silently disappear: the whole raw hop
    becomes the (untrusted) host text with port 0, so it can never be mistaken
    for a trusted proxy. A missing port is reported as ASGI's 0.
    """
    parsed = parse_host(raw)
    if parsed is None:
        return HostPort(raw, 0)
    if parsed.port is None and _has_port_suffix(raw):
        return HostPort(raw, 0)
    return HostPort(parsed.host, 0 if parsed.port is None else parsed.port)


def _resolve_ip_hops(
    peer_text: str,
    hops: list[str],
    trusted: TrustedNetworks,
    invalid_hop: InvalidHopPolicy,
) -> tuple[str, int | None, int | None]:
    first_untrusted = _first_untrusted_index(hops, trusted)
    if invalid_hop is InvalidHopPolicy.PEER:
        # Dispatch parses every entry before walking: one bad hop anywhere
        # poisons the header, even left of the first untrusted hop.
        for raw in hops:
            if parse_ip(raw) is None:
                return peer_text, None, first_untrusted
    if first_untrusted is None:
        return str(parse_ip(hops[0])), None, None
    address = parse_ip(hops[first_untrusted])
    if address is None:
        return hops[first_untrusted], None, first_untrusted
    return str(address), None, first_untrusted


def _resolve_client(
    peer: str | None,
    peer_address: IpAddress | None,
    trusted_peer: bool,
    hops: list[str],
    trusted: TrustedNetworks,
    invalid_hop: InvalidHopPolicy,
    hop_format: HopFormat,
) -> tuple[str | None, int | None, int | None]:
    if peer is None or not peer.strip():
        return None, None, None
    peer_text = str(peer_address) if peer_address is not None else peer.strip()
    if not trusted_peer or not hops:
        return peer_text, None, None

    if hop_format is HopFormat.IP:
        return _resolve_ip_hops(peer_text, hops, trusted, invalid_hop)

    if invalid_hop is InvalidHopPolicy.PEER:
        for raw in hops:
            if parse_ip(_parse_hop(raw).host) is None:
                return peer_text, None, None

    leftmost_host: str | None = None
    leftmost_port: int | None = None
    for raw in reversed(hops):
        hop = _parse_hop(raw)
        leftmost_host, leftmost_port = hop.host, hop.port
        address = parse_ip(hop.host)
        if address is None or not trusted.trusts(address):
            return hop.host, hop.port, None
    return leftmost_host, leftmost_port, None


def resolve_client(
    peer: str | None,
    forwarded_for: str | None,
    trusted: TrustedNetworks,
    *,
    invalid_hop: InvalidHopPolicy = InvalidHopPolicy.PEER,
    hop_format: HopFormat = HopFormat.IP,
) -> str | None:
    """Resolve only the client address half of :func:`resolve`."""
    peer_address, trusted_peer = _trusted_address(peer, trusted)
    hops = _split(forwarded_for)
    client_ip, _, _ = _resolve_client(
        peer, peer_address, trusted_peer, hops, trusted, invalid_hop, hop_format
    )
    return client_ip


def _resolve_scheme_value(
    trusted_peer: bool,
    forwarded_proto: str | None,
    scheme_policy: SchemePolicy,
    aligned_index: int,
) -> str | None:
    if not trusted_peer or not forwarded_proto:
        return None
    if scheme_policy is SchemePolicy.WHOLE:
        value = forwarded_proto.strip()
        if not value or "," in value:
            return None
        return _normalize_scheme(value)
    protos = _split(forwarded_proto)
    if not protos:
        return None
    return _normalize_scheme(protos[min(aligned_index, len(protos) - 1)])


def _aligned_index(hops: list[str], trusted: TrustedNetworks) -> int:
    if not hops:
        return 0
    found = _first_untrusted_index(hops, trusted)
    return 0 if found is None else found


def resolve_scheme(
    peer: str | None,
    forwarded_proto: str | None,
    trusted: TrustedNetworks,
    *,
    forwarded_for: str | None = None,
    scheme_policy: SchemePolicy = SchemePolicy.WHOLE,
) -> str | None:
    """Resolve the forwarded scheme, or ``None`` when it may not be trusted.

    The scheme is honoured only when the direct peer is trusted. With
    :attr:`SchemePolicy.ALIGNED` and a forwarded chain, the protocol entry at
    the first untrusted hop is used (clamped); otherwise the first entry is.
    ``ws``/``wss`` normalize to ``http``/``https`` and unknown values yield
    ``None``.
    """
    _, trusted_peer = _trusted_address(peer, trusted)
    aligned_index = 0
    if trusted_peer and forwarded_proto and scheme_policy is SchemePolicy.ALIGNED:
        aligned_index = _aligned_index(_split(forwarded_for), trusted)
    return _resolve_scheme_value(trusted_peer, forwarded_proto, scheme_policy, aligned_index)


def resolve(
    peer: str | None,
    forwarded_for: str | None,
    forwarded_proto: str | None,
    trusted: TrustedNetworks,
    *,
    invalid_hop: InvalidHopPolicy = InvalidHopPolicy.PEER,
    hop_format: HopFormat = HopFormat.IP,
    scheme_policy: SchemePolicy = SchemePolicy.WHOLE,
) -> ResolvedRequest:
    """Resolve the believed client endpoint and scheme in one pass."""
    peer_address, trusted_peer = _trusted_address(peer, trusted)
    hops = _split(forwarded_for)
    client_ip, client_port, first_untrusted = _resolve_client(
        peer, peer_address, trusted_peer, hops, trusted, invalid_hop, hop_format
    )
    aligned_index = 0
    if trusted_peer and forwarded_proto and scheme_policy is SchemePolicy.ALIGNED:
        if hop_format is HopFormat.IP:
            aligned_index = 0 if first_untrusted is None else first_untrusted
        else:
            aligned_index = _aligned_index(hops, trusted)
    scheme = _resolve_scheme_value(trusted_peer, forwarded_proto, scheme_policy, aligned_index)
    return ResolvedRequest(
        client_ip=client_ip,
        client_port=client_port,
        scheme=scheme,
        trusted_peer=trusted_peer,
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
