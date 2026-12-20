"""Raw-ASGI adapters: scope rewriting and Host/Origin rejection."""

from __future__ import annotations

import asyncio
from typing import Any

from quoin_net import (
    HopFormat,
    HostOriginMiddleware,
    ProxyHeadersMiddleware,
    TrustedNetworks,
    apply_forwarded_headers,
)

TRUSTED = TrustedNetworks(["10.0.0.0/8"])


def _scope(**overrides: Any) -> dict[str, Any]:
    scope: dict[str, Any] = {
        "type": "http",
        "scheme": "http",
        "client": ("10.0.0.5", 50000),
        "headers": [],
        "path": "/",
    }
    scope.update(overrides)
    return scope


async def _receive() -> dict[str, Any]:
    return {"type": "http.request", "body": b"", "more_body": False}


async def _send(message: dict[str, Any]) -> None:
    return None


def _apply(scope: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    apply_forwarded_headers(scope, TRUSTED, **kwargs)
    return scope


def test_apply_forwarded_headers_rewrites_trusted_peer() -> None:
    scope = _scope(
        headers=[
            (b"x-forwarded-for", b"9.9.9.9, 198.51.100.7"),
            (b"x-forwarded-proto", b"https"),
        ]
    )
    _apply(scope)
    assert scope["client"] == ("198.51.100.7", 50000)
    assert scope["scheme"] == "https"


def test_apply_forwarded_headers_ignores_untrusted_peer() -> None:
    scope = _scope(
        client=("203.0.113.9", 1234),
        headers=[
            (b"x-forwarded-for", b"1.1.1.1"),
            (b"x-forwarded-proto", b"https"),
        ],
    )
    _apply(scope)
    assert scope["client"] == ("203.0.113.9", 1234)
    assert scope["scheme"] == "http"


def test_apply_forwarded_headers_without_headers_keeps_scope() -> None:
    scope = _scope()
    _apply(scope)
    assert scope["client"] == ("10.0.0.5", 50000)
    assert scope["scheme"] == "http"


def test_apply_forwarded_headers_websocket_scheme_mapping() -> None:
    scope = _scope(
        type="websocket",
        scheme="ws",
        headers=[(b"x-forwarded-proto", b"wss")],
    )
    _apply(scope)
    assert scope["scheme"] == "wss"

    scope = _scope(
        type="websocket",
        scheme="ws",
        headers=[(b"x-forwarded-proto", b"https")],
    )
    _apply(scope)
    assert scope["scheme"] == "wss"


def test_apply_forwarded_headers_joins_forwarded_for_and_last_proto_wins() -> None:
    scope = _scope(
        headers=[
            (b"x-forwarded-for", b"9.9.9.9"),
            (b"x-forwarded-for", b"198.51.100.7"),
            (b"x-forwarded-proto", b"https"),
            (b"x-forwarded-proto", b"http"),
        ]
    )
    _apply(scope)
    assert scope["client"] == ("198.51.100.7", 50000)
    assert scope["scheme"] == "http"


def test_apply_forwarded_headers_preserves_host_port_when_resolved() -> None:
    scope = _scope(
        headers=[
            (b"x-forwarded-for", b"203.0.113.9:443, 10.0.0.2"),
        ]
    )
    _apply(scope, hop_format=HopFormat.HOST_PORT)
    assert scope["client"] == ("203.0.113.9", 443)


def test_apply_forwarded_headers_ignores_non_http_scope() -> None:
    scope = {"type": "lifespan"}
    _apply(scope)
    assert scope == {"type": "lifespan"}


def test_apply_forwarded_headers_tolerates_short_or_invalid_client_tuple() -> None:
    for client in (("10.0.0.5",), ("10.0.0.5", "not-a-port")):
        scope = _scope(client=client, headers=[(b"x-forwarded-for", b"198.51.100.7")])
        _apply(scope)
        assert scope["client"] == ("198.51.100.7", 0)


def test_apply_forwarded_headers_without_client_does_not_crash() -> None:
    scope = _scope()
    del scope["client"]
    _apply(
        scope,
    )
    assert "client" not in scope


def test_proxy_headers_middleware_wraps_app() -> None:
    captured: dict[str, Any] = {}

    async def inner(scope: dict[str, Any], receive: Any, send: Any) -> None:
        captured.update(scope)

    scope = _scope(headers=[(b"x-forwarded-proto", b"https")])
    middleware = ProxyHeadersMiddleware(inner, TRUSTED)
    asyncio.run(middleware(scope, _receive, _send))
    assert captured["scheme"] == "https"
    assert captured["client"] == ("10.0.0.5", 50000)


def _run_host_origin(scope: dict[str, Any], **kwargs: Any) -> tuple[bool, list[dict[str, Any]]]:
    called = False
    sent: list[dict[str, Any]] = []

    async def inner(inner_scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal called
        called = True

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    middleware = HostOriginMiddleware(inner, **kwargs)
    asyncio.run(middleware(scope, _receive, send))
    return called, sent


def test_host_origin_allows_matching_host() -> None:
    scope = _scope(headers=[(b"host", b"example.com:8000")])
    called, sent = _run_host_origin(scope, allowed_hosts=["example.com"])
    assert called
    assert sent == []


def test_host_origin_rejects_untrusted_host() -> None:
    scope = _scope(headers=[(b"host", b"evil.example")])
    called, sent = _run_host_origin(scope, allowed_hosts=["example.com"])
    assert not called
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 403
    assert sent[1]["body"] == b"forbidden\n"


def test_host_origin_custom_status() -> None:
    scope = _scope(headers=[(b"host", b"evil.example")])
    _, sent = _run_host_origin(scope, allowed_hosts=["example.com"], status_code=400)
    assert sent[0]["status"] == 400


def test_host_origin_origin_allowlist() -> None:
    allowed = ["https://example.com"]
    scope = _scope(headers=[(b"host", b"example.com"), (b"origin", b"https://example.com")])
    called, _ = _run_host_origin(scope, allowed_origins=allowed)
    assert called

    scope = _scope(headers=[(b"host", b"example.com"), (b"origin", b"https://evil.example")])
    called, sent = _run_host_origin(scope, allowed_origins=allowed)
    assert not called
    assert sent[0]["status"] == 403


def test_host_origin_requires_same_origin_when_configured() -> None:
    scope = _scope(headers=[(b"host", b"example.com"), (b"origin", b"http://example.com")])
    called, _ = _run_host_origin(scope, require_same_origin=True)
    assert called

    scope = _scope(headers=[(b"host", b"example.com"), (b"origin", b"http://other.example")])
    called, _ = _run_host_origin(scope, require_same_origin=True)
    assert not called


def test_host_origin_same_origin_modes() -> None:
    scope = _scope(headers=[(b"host", b"example.com:80"), (b"origin", b"http://example.com")])
    called, _ = _run_host_origin(scope, require_same_origin=True)
    assert called
    called, _ = _run_host_origin(scope, require_same_origin=True, same_origin_default_ports=False)
    assert not called


def test_host_origin_missing_origin_is_allowed() -> None:
    scope = _scope(headers=[(b"host", b"example.com")])
    called, _ = _run_host_origin(
        scope, allowed_origins=["https://example.com"], require_same_origin=True
    )
    assert called


def test_host_origin_rejects_websocket_with_close() -> None:
    scope = _scope(
        type="websocket",
        headers=[(b"host", b"evil.example")],
    )
    called, sent = _run_host_origin(scope, allowed_hosts=["example.com"])
    assert not called
    assert sent == [{"type": "websocket.close", "code": 1008}]


def test_host_origin_ignores_non_http_scope() -> None:
    scope = {"type": "lifespan"}
    called, sent = _run_host_origin(scope, allowed_hosts=["example.com"])
    assert called
    assert sent == []
