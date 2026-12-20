"""Quoin: framework-free request-trust primitives for ASGI applications."""

from __future__ import annotations

from quoin_net.addresses import (
    InvalidEntryPolicy,
    IpAddress,
    IpNetwork,
    TrustedNetworks,
    normalize_entries,
    parse_ip,
    parse_network,
)
from quoin_net.asgi import (
    ASGIApp,
    HostOriginMiddleware,
    Message,
    ProxyHeadersMiddleware,
    Receive,
    Scope,
    Send,
    apply_forwarded_headers,
)
from quoin_net.forwarded import (
    HopFormat,
    InvalidHopPolicy,
    ResolvedRequest,
    SchemePolicy,
    is_trusted_peer,
    resolve,
    resolve_client,
    resolve_scheme,
)
from quoin_net.hosts import (
    HostPort,
    host_header_is_safe,
    host_matches,
    origin_allowed,
    origin_matches,
    origin_tuple,
    parse_host,
)

__version__ = "0.1.0"

__all__ = [
    "ASGIApp",
    "HopFormat",
    "HostOriginMiddleware",
    "HostPort",
    "InvalidEntryPolicy",
    "InvalidHopPolicy",
    "IpAddress",
    "IpNetwork",
    "Message",
    "ProxyHeadersMiddleware",
    "Receive",
    "ResolvedRequest",
    "SchemePolicy",
    "Scope",
    "Send",
    "TrustedNetworks",
    "__version__",
    "apply_forwarded_headers",
    "host_header_is_safe",
    "host_matches",
    "is_trusted_peer",
    "normalize_entries",
    "origin_allowed",
    "origin_matches",
    "origin_tuple",
    "parse_host",
    "parse_ip",
    "parse_network",
    "resolve",
    "resolve_client",
    "resolve_scheme",
]
