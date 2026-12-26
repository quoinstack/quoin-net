"""Forwarded-chain resolution: invalid hops, IPv6, schemes and ports."""

from __future__ import annotations

from quoin_net import (
    HopFormat,
    InvalidHopPolicy,
    SchemePolicy,
    TrustedNetworks,
    is_trusted_peer,
    resolve,
    resolve_client,
    resolve_scheme,
)

TRUSTED = TrustedNetworks(["10.0.0.0/8", "2001:db8::/32", "::1"])


def test_untrusted_peer_ignores_spoofed_chain() -> None:
    assert resolve_client("203.0.113.9", "1.1.1.1, 2.2.2.2", TRUSTED) == "203.0.113.9"


def test_unparseable_peer_is_returned_raw() -> None:
    assert resolve_client("unknown", "1.1.1.1", TRUSTED) == "unknown"
    assert resolve_client(None, "1.1.1.1", TRUSTED) is None


def test_trusted_peer_without_chain_is_peer() -> None:
    assert resolve_client("10.0.0.5", None, TRUSTED) == "10.0.0.5"
    assert resolve_client("10.0.0.5", "", TRUSTED) == "10.0.0.5"
    assert resolve_client("2001:0db8:0:0:0:0:0:5", None, TRUSTED) == "2001:db8::5"


def test_rightmost_untrusted_hop_wins() -> None:
    assert resolve_client("10.0.0.5", "9.9.9.9, 198.51.100.7", TRUSTED) == "198.51.100.7"


def test_trusted_hops_are_skipped_right_to_left() -> None:
    assert resolve_client("10.0.0.5", "9.9.9.9, 198.51.100.7, 10.0.0.9", TRUSTED) == "198.51.100.7"


def test_all_hops_trusted_falls_back_to_leftmost() -> None:
    assert resolve_client("10.0.0.3", "10.0.0.1, 10.0.0.2", TRUSTED) == "10.0.0.1"


def test_empty_chain_entries_are_ignored() -> None:
    assert resolve_client("10.0.0.5", " , 198.51.100.7, ", TRUSTED) == "198.51.100.7"


def test_invalid_hop_peer_policy_poisons_anywhere_in_header() -> None:
    assert (
        resolve_client(
            "10.0.0.5",
            "bogus, 198.51.100.7",
            TRUSTED,
            invalid_hop=InvalidHopPolicy.PEER,
        )
        == "10.0.0.5"
    )
    assert (
        resolve_client(
            "10.0.0.5",
            "198.51.100.7, bogus",
            TRUSTED,
            invalid_hop=InvalidHopPolicy.PEER,
        )
        == "10.0.0.5"
    )


def test_invalid_hop_hop_policy_uses_first_bad_hop_from_right() -> None:
    assert (
        resolve_client(
            "10.0.0.5",
            "198.51.100.7, bogus",
            TRUSTED,
            invalid_hop=InvalidHopPolicy.HOP,
        )
        == "bogus"
    )
    # A malformed hop left of the real client was supplied by that client and
    # is never reached.
    assert (
        resolve_client(
            "10.0.0.5",
            "bogus, 198.51.100.7",
            TRUSTED,
            invalid_hop=InvalidHopPolicy.HOP,
        )
        == "198.51.100.7"
    )


def test_hop_with_port_is_invalid_in_ip_format() -> None:
    assert (
        resolve_client(
            "10.0.0.5",
            "10.0.0.2:1234, 203.0.113.9",
            TRUSTED,
            invalid_hop=InvalidHopPolicy.HOP,
        )
        == "203.0.113.9"
    )
    assert (
        resolve_client(
            "10.0.0.5",
            "203.0.113.9, 10.0.0.2:1234",
            TRUSTED,
            invalid_hop=InvalidHopPolicy.HOP,
        )
        == "10.0.0.2:1234"
    )


def test_host_port_format_matches_trust_on_host_and_keeps_port() -> None:
    result = resolve(
        "10.0.0.5",
        "203.0.113.9:443, 10.0.0.2",
        None,
        TRUSTED,
        hop_format=HopFormat.HOST_PORT,
    )
    assert (result.client_ip, result.client_port) == ("203.0.113.9", 443)

    all_trusted = resolve(
        "10.0.0.5",
        "[2001:db8::1]:8443, 10.0.0.2",
        None,
        TRUSTED,
        hop_format=HopFormat.HOST_PORT,
    )
    assert (all_trusted.client_ip, all_trusted.client_port) == ("2001:db8::1", 8443)


def test_host_port_invalid_port_is_untrusted_client() -> None:
    result = resolve(
        "10.0.0.5",
        "203.0.113.9, 10.0.0.2:abc",
        None,
        TRUSTED,
        hop_format=HopFormat.HOST_PORT,
        invalid_hop=InvalidHopPolicy.HOP,
    )
    assert (result.client_ip, result.client_port) == ("10.0.0.2:abc", 0)
    # A malformed bracketed hop is also kept whole instead of trusting the
    # bracket host with a silently stripped port.
    bracketed = resolve(
        "10.0.0.5",
        "[::1]:abc",
        None,
        TRUSTED,
        hop_format=HopFormat.HOST_PORT,
        invalid_hop=InvalidHopPolicy.HOP,
    )
    assert (bracketed.client_ip, bracketed.client_port) == ("[::1]:abc", 0)


def test_host_port_format_invalid_hop_policies() -> None:
    assert (
        resolve(
            "10.0.0.5",
            "[::1, 203.0.113.9",
            None,
            TRUSTED,
            hop_format=HopFormat.HOST_PORT,
            invalid_hop=InvalidHopPolicy.PEER,
        ).client_ip
        == "10.0.0.5"
    )
    assert (
        resolve(
            "10.0.0.5",
            "203.0.113.9, [::1",
            None,
            TRUSTED,
            hop_format=HopFormat.HOST_PORT,
            invalid_hop=InvalidHopPolicy.HOP,
        ).client_ip
        == "[::1"
    )


def test_mixed_ip_versions_do_not_raise() -> None:
    assert resolve_client("10.0.0.5", "9.9.9.9, 2001:db9::7", TRUSTED) == "2001:db9::7"
    v6_peer = resolve_client("2001:db8::5", "9.9.9.9, 198.51.100.7", TRUSTED)
    assert v6_peer == "198.51.100.7"


def test_is_trusted_peer() -> None:
    assert is_trusted_peer("10.0.0.5", TRUSTED)
    assert is_trusted_peer("::1", TRUSTED)
    assert not is_trusted_peer("203.0.113.9", TRUSTED)
    assert not is_trusted_peer("bogus", TRUSTED)
    assert not is_trusted_peer(None, TRUSTED)


def test_scheme_requires_trusted_peer() -> None:
    assert resolve_scheme("203.0.113.9", "https", TRUSTED) is None
    assert resolve_scheme("10.0.0.5", "https", TRUSTED) == "https"


def test_scheme_normalization_and_whole_policy() -> None:
    assert resolve_scheme("10.0.0.5", "https", TRUSTED) == "https"
    # WHOLE (the Dispatch/Plogger shape) rejects a comma-joined header.
    assert resolve_scheme("10.0.0.5", "https, http", TRUSTED) is None
    assert (
        resolve_scheme("10.0.0.5", "https, http", TRUSTED, scheme_policy=SchemePolicy.FIRST)
        == "https"
    )
    assert (
        resolve_scheme("10.0.0.5", "http, HTTPS", TRUSTED, scheme_policy=SchemePolicy.FIRST)
        == "http"
    )
    assert resolve_scheme("10.0.0.5", "ws", TRUSTED) == "http"
    assert resolve_scheme("10.0.0.5", "wss", TRUSTED) == "https"
    assert resolve_scheme("10.0.0.5", "ftp", TRUSTED) is None
    assert resolve_scheme("10.0.0.5", " , ", TRUSTED, scheme_policy=SchemePolicy.FIRST) is None
    assert resolve_scheme("10.0.0.5", "", TRUSTED) is None
    assert resolve_scheme("10.0.0.5", None, TRUSTED) is None


def test_scheme_aligned_policy_uses_untrusted_hop_index() -> None:
    assert (
        resolve_scheme(
            "10.0.0.5",
            "https, http",
            TRUSTED,
            forwarded_for="9.9.9.9, 198.51.100.7",
            scheme_policy=SchemePolicy.ALIGNED,
        )
        == "http"
    )
    assert (
        resolve_scheme(
            "10.0.0.5",
            "https, http",
            TRUSTED,
            forwarded_for="10.0.0.1, 10.0.0.2",
            scheme_policy=SchemePolicy.ALIGNED,
        )
        == "https"
    )


def test_scheme_aligned_policy_with_empty_chain_uses_first() -> None:
    assert (
        resolve_scheme(
            "10.0.0.5",
            "https, http",
            TRUSTED,
            forwarded_for=" , ",
            scheme_policy=SchemePolicy.ALIGNED,
        )
        == "https"
    )


def test_scheme_aligned_policy_clamps_short_proto_chain() -> None:
    assert (
        resolve_scheme(
            "10.0.0.5",
            "https",
            TRUSTED,
            forwarded_for="9.9.9.9, 198.51.100.7",
            scheme_policy=SchemePolicy.ALIGNED,
        )
        == "https"
    )


def test_scheme_aligned_policy_without_chain_uses_first() -> None:
    assert (
        resolve_scheme(
            "10.0.0.5",
            "https, http",
            TRUSTED,
            scheme_policy=SchemePolicy.ALIGNED,
        )
        == "https"
    )


def test_resolve_host_port_aligned_scheme_uses_raw_chain_indices() -> None:
    result = resolve(
        "10.0.0.5",
        "10.0.0.1, 10.0.0.2:1234",
        "https, http",
        TRUSTED,
        hop_format=HopFormat.HOST_PORT,
        scheme_policy=SchemePolicy.ALIGNED,
    )
    assert (result.client_ip, result.client_port) == ("10.0.0.1", 0)
    assert result.scheme == "http"


def test_resolve_combines_client_scheme_and_flags() -> None:
    trusted = resolve(
        "10.0.0.5",
        "9.9.9.9, 198.51.100.7",
        "https",
        TRUSTED,
    )
    assert trusted.client_ip == "198.51.100.7"
    assert trusted.client_port is None
    assert trusted.scheme == "https"
    assert trusted.trusted_peer is True

    untrusted = resolve("203.0.113.9", "9.9.9.9", "https", TRUSTED)
    assert untrusted.client_ip == "203.0.113.9"
    assert untrusted.scheme is None
    assert untrusted.trusted_peer is False
