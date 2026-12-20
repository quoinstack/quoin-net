"""Raw-ASGI adapters over the request-trust core (scope dicts only).

No Starlette or FastAPI is imported. The middleware reads and writes the ASGI
scope exactly as the specification defines it, so a host can use it directly
or wrap it in its own framework middleware.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable, MutableMapping
from typing import Any

from quoin_net.addresses import TrustedNetworks
from quoin_net.forwarded import (
    HopFormat,
    InvalidHopPolicy,
    SchemePolicy,
    resolve,
)
from quoin_net.hosts import host_matches, origin_allowed, origin_matches

type Scope = MutableMapping[str, Any]
type Message = MutableMapping[str, Any]
type Receive = Callable[[], Awaitable[Message]]
type Send = Callable[[Message], Awaitable[None]]
type ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_HTTP_TYPES = frozenset({"http", "websocket"})


def _header_values(scope: Scope, name: bytes) -> list[str]:
    return [
        value.decode("latin-1").strip()
        for key, value in (scope.get("headers") or [])
        if key.lower() == name
    ]


def _first_header(scope: Scope, name: bytes) -> str | None:
    values = _header_values(scope, name)
    return values[0] if values else None


def apply_forwarded_headers(
    scope: Scope,
    trusted: TrustedNetworks,
    *,
    invalid_hop: InvalidHopPolicy = InvalidHopPolicy.PEER,
    hop_format: HopFormat = HopFormat.IP,
    scheme_policy: SchemePolicy = SchemePolicy.FIRST,
) -> None:
    """Rewrite ``scope["client"]`` and ``scope["scheme"]`` in place.

    Only ``http`` and ``websocket`` scopes are touched, and only when the
    direct peer is trusted. Multiple ``X-Forwarded-For` header lines are
    joined in order; the last ``X-Forwarded-Proto` line wins (the closest
    proxy's value), matching Plogger's adapter. A resolved scheme is mapped
    back to ``ws``/``wss`` for websocket scopes.
    """
    if scope.get("type") not in _HTTP_TYPES:
        return
    client = scope.get("client")
    peer: str | None = None
    port = 0
    if isinstance(client, (tuple, list)) and client:
        peer = str(client[0]) if client[0] else None
        if len(client) > 1 and isinstance(client[1], int):
            port = client[1]
    forwarded_for = ", ".join(_header_values(scope, b"x-forwarded-for")) or None
    proto_values = _header_values(scope, b"x-forwarded-proto")
    forwarded_proto = proto_values[-1] if proto_values else None
    result = resolve(
        peer,
        forwarded_for,
        forwarded_proto,
        trusted,
        invalid_hop=invalid_hop,
        hop_format=hop_format,
        scheme_policy=scheme_policy,
    )
    if not result.trusted_peer:
        return
    if result.client_ip is not None:
        scope["client"] = (
            result.client_ip,
            result.client_port if result.client_port is not None else port,
        )
    if result.scheme is not None:
        if scope.get("type") == "websocket":
            scope["scheme"] = "wss" if result.scheme == "https" else "ws"
        else:
            scope["scheme"] = result.scheme


class ProxyHeadersMiddleware:
    """Apply forwarded headers from trusted peers, then call the app."""

    def __init__(
        self,
        app: ASGIApp,
        trusted: TrustedNetworks,
        *,
        invalid_hop: InvalidHopPolicy = InvalidHopPolicy.PEER,
        hop_format: HopFormat = HopFormat.IP,
        scheme_policy: SchemePolicy = SchemePolicy.FIRST,
    ) -> None:
        self.app = app
        self.trusted = trusted
        self.invalid_hop = invalid_hop
        self.hop_format = hop_format
        self.scheme_policy = scheme_policy

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        apply_forwarded_headers(
            scope,
            self.trusted,
            invalid_hop=self.invalid_hop,
            hop_format=self.hop_format,
            scheme_policy=self.scheme_policy,
        )
        await self.app(scope, receive, send)


class HostOriginMiddleware:
    """Reject requests whose Host or Origin fails an injected policy.

    ``allowed_hosts`` uses the wildcard-aware matcher; ``allowed_origins`` is
    an exact normalized allowlist; ``require_same_origin`` additionally
    compares a present Origin with the Host header. A missing Origin is
    always allowed, because non-browser clients do not send one; the
    allowlist and same-origin checks apply only when an Origin is present.
    ``same_origin_default_ports`` selects the comparison mode: ``True``
    (default) normalizes default ports like Dispatch, ``False`` compares the
    Origin netloc text with Host like Plogger. Only ``http`` and
    ``websocket`` scopes are checked; rejections never call the wrapped app.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_hosts: Iterable[str] = (),
        allowed_origins: Iterable[str] = (),
        require_same_origin: bool = False,
        same_origin_default_ports: bool = True,
        status_code: int = 403,
    ) -> None:
        self.app = app
        self.allowed_hosts = tuple(str(entry) for entry in allowed_hosts)
        self.allowed_origins = tuple(str(entry) for entry in allowed_origins)
        self.require_same_origin = require_same_origin
        self.same_origin_default_ports = same_origin_default_ports
        self.status_code = status_code

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") not in _HTTP_TYPES:
            await self.app(scope, receive, send)
            return
        host = _first_header(scope, b"host")
        origin = _first_header(scope, b"origin")
        if self.allowed_hosts and not host_matches(host, self.allowed_hosts):
            await self._reject(scope, send)
            return
        if origin:
            if self.allowed_origins and not origin_allowed(
                origin, self.allowed_origins, allow_missing=False
            ):
                await self._reject(scope, send)
                return
            if self.require_same_origin and not origin_matches(
                origin, host, default_ports=self.same_origin_default_ports
            ):
                await self._reject(scope, send)
                return
        await self.app(scope, receive, send)

    async def _reject(self, scope: Scope, send: Send) -> None:
        if scope.get("type") == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        body = b"forbidden\n"
        await send(
            {
                "type": "http.response.start",
                "status": self.status_code,
                "headers": [
                    (b"content-type", b"text/plain; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


__all__ = [
    "ASGIApp",
    "HostOriginMiddleware",
    "Message",
    "ProxyHeadersMiddleware",
    "Receive",
    "Scope",
    "Send",
    "apply_forwarded_headers",
]
