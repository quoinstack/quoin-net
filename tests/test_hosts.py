"""Host parsing, safe-Host predicate and Origin matching."""

from __future__ import annotations

from quoin_net import (
    HostPort,
    host_header_is_safe,
    host_matches,
    origin_allowed,
    origin_matches,
    origin_tuple,
    parse_host,
)


def test_host_header_is_safe_accepts_shared_syntax() -> None:
    assert host_header_is_safe("example.com")
    assert host_header_is_safe("example.com:8000")
    assert host_header_is_safe("127.0.0.1:8000")
    assert host_header_is_safe("[::1]:8000")
    assert host_header_is_safe("[2001:db8::1]")
    assert host_header_is_safe("a" * 255)


def test_host_header_is_safe_rejects_unsafe_values() -> None:
    assert not host_header_is_safe(None)
    assert not host_header_is_safe("")
    assert not host_header_is_safe("a" * 256)
    assert not host_header_is_safe("evil.example;x")
    assert not host_header_is_safe("evil.example/x")
    assert not host_header_is_safe("two words")
    assert not host_header_is_safe("under_score.example")
    assert not host_header_is_safe('quote"example')
    assert not host_header_is_safe("example.com\n")
    assert not host_header_is_safe("exämple.com")


def test_parse_host_plain_and_port() -> None:
    assert parse_host("example.com") == HostPort("example.com", None)
    assert parse_host("Example.COM:8000") == HostPort("example.com", 8000)
    assert parse_host(" example.com ") == HostPort("example.com", None)


def test_parse_host_ipv6_brackets() -> None:
    assert parse_host("[::1]") == HostPort("::1", None)
    assert parse_host("[::1]:8000") == HostPort("::1", 8000)
    assert parse_host("[2001:DB8::1]:443") == HostPort("2001:db8::1", 443)
    # A bare IPv6 literal has no unambiguous port and is kept whole.
    assert parse_host("2001:db8::1") == HostPort("2001:db8::1", None)


def test_parse_host_malformed_values() -> None:
    assert parse_host(None) is None
    assert parse_host("") is None
    assert parse_host("   ") is None
    assert parse_host("[::1") is None
    assert parse_host("[]") is None
    assert parse_host("[::1]x") is None
    assert parse_host(":8000") is None


def test_parse_host_invalid_ports_are_dropped() -> None:
    assert parse_host("example.com:abc") == HostPort("example.com", None)
    assert parse_host("example.com:99999") == HostPort("example.com", None)
    assert parse_host("[::1]:abc") == HostPort("::1", None)


def test_host_matches_exact_case_insensitive_and_port_stripped() -> None:
    assert host_matches("example.com", ["example.com"])
    assert host_matches("Example.COM", ["example.com"])
    assert host_matches("localhost:8000", ["localhost"])
    assert not host_matches("localhost:8001", ["localhost:8000"])


def test_host_matches_wildcard_subdomains() -> None:
    allowed = ["*.example.com"]
    assert host_matches("api.example.com", allowed)
    assert host_matches("deep.api.example.com", allowed)
    assert host_matches("example.com", allowed)
    assert not host_matches("badexample.com", allowed)
    assert not host_matches("api.example.org", allowed)


def test_host_matches_ipv6_and_empty_inputs() -> None:
    assert host_matches("[::1]:8000", ["[::1]"])
    assert not host_matches("[::1]:8000", ["[::1]:9000"])
    assert not host_matches(None, ["example.com"])
    assert not host_matches("", ["example.com"])
    assert not host_matches("example.com", [])
    assert host_matches("example.com", ["", "example.com"])


def test_origin_tuple_normalizes_default_ports() -> None:
    assert origin_tuple("http://example.com") == ("http", "example.com", 80)
    assert origin_tuple("https://example.com") == ("https", "example.com", 443)
    assert origin_tuple("https://example.com:8443") == ("https", "example.com", 8443)
    assert origin_tuple("ws://example.com") == ("http", "example.com", 80)
    assert origin_tuple("wss://example.com") == ("https", "example.com", 443)
    assert origin_tuple("http://[::1]:8000") == ("http", "::1", 8000)


def test_origin_tuple_rejects_invalid_values() -> None:
    assert origin_tuple(None) is None
    assert origin_tuple("") is None
    assert origin_tuple("example.com") is None
    assert origin_tuple("ftp://example.com") is None
    assert origin_tuple("http://") is None
    assert origin_tuple("http://example.com:bad") is None


def test_origin_matches_default_port_normalization() -> None:
    assert origin_matches("http://example.com", "example.com")
    assert origin_matches("http://example.com", "example.com:80")
    assert origin_matches("https://example.com", "example.com:443")
    assert not origin_matches("https://example.com", "example.com:80")
    assert not origin_matches("http://example.com", "example.com:443")


def test_origin_matches_missing_and_malformed_values() -> None:
    assert not origin_matches(None, "example.com")
    assert origin_matches(None, "example.com", allow_missing=True)
    assert not origin_matches("http://example.com", None)
    assert not origin_matches("ftp://example.com", "example.com")
    assert not origin_matches("http://[::1", "[::1]")
    assert not origin_matches("http://example.com", "[::1")
    assert not origin_matches("http://example.com", ":8000")


def test_origin_matches_ipv6() -> None:
    assert origin_matches("http://[::1]:8000", "[::1]:8000")
    assert origin_matches("http://[::1]", "[::1]:80")
    assert not origin_matches("http://[::1]", "[::1]:8000")


def test_origin_matches_netloc_mode() -> None:
    assert origin_matches("http://example.com", "example.com", default_ports=False)
    assert not origin_matches("http://example.com", "example.com:80", default_ports=False)
    assert origin_matches("https://example.com", "example.com", default_ports=False)
    assert origin_matches(None, "example.com", default_ports=False, allow_missing=True)
    assert not origin_matches("http://[::1", "example.com", default_ports=False)


def test_origin_allowed_normalizes_entries() -> None:
    assert origin_allowed("https://example.com", ["https://example.com"])
    assert origin_allowed("https://example.com:443", ["https://example.com"])
    assert origin_allowed("ws://example.com", ["http://example.com"])
    assert not origin_allowed("http://example.com", ["https://example.com"])
    assert not origin_allowed("https://example.com", [])
    assert origin_allowed("https://example.com", ["bogus", "https://example.com"])


def test_origin_helpers_reject_userinfo() -> None:
    assert origin_tuple("http://user:pass@example.com") is None
    assert not origin_matches("http://user@example.com", "example.com")
    assert not origin_matches("http://example.com", "user@example.com")
    assert not origin_matches("http://user@example.com", "example.com", default_ports=False)
    assert not origin_matches("http://example.com", "user@example.com", default_ports=False)
    assert not origin_allowed("http://user@example.com", ["http://example.com"])


def test_origin_allowed_missing_and_invalid() -> None:
    assert origin_allowed(None, ["https://example.com"])
    assert not origin_allowed(None, ["https://example.com"], allow_missing=False)
    assert not origin_allowed("bogus", ["https://example.com"])
    assert not origin_allowed("https://example.com:bad", ["https://example.com"])
