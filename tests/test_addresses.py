"""Address parsing, entry normalization and the cached matcher."""

from __future__ import annotations

import ipaddress

import pytest

from quoin_net import (
    InvalidEntryPolicy,
    TrustedNetworks,
    normalize_entries,
    parse_ip,
    parse_network,
)


def test_parse_ip_accepts_ipv4_ipv6_and_strips() -> None:
    assert parse_ip(" 203.0.113.9 ") == ipaddress.ip_address("203.0.113.9")
    assert parse_ip("2001:db8::1") == ipaddress.ip_address("2001:db8::1")
    assert parse_ip("") is None
    assert parse_ip(None) is None


def test_parse_ip_rejects_garbage_and_host_port() -> None:
    assert parse_ip("bogus") is None
    assert parse_ip("10.0.0.1:8000") is None
    assert parse_ip("999.1.1.1") is None


def test_parse_network_accepts_cidr_bare_and_host_bits() -> None:
    assert parse_network("10.0.0.0/8") == ipaddress.ip_network("10.0.0.0/8")
    assert parse_network("10.1.2.3/8") == ipaddress.ip_network("10.0.0.0/8")
    assert parse_network("192.0.2.1") == ipaddress.ip_network("192.0.2.1/32")
    assert parse_network("2001:db8::1") == ipaddress.ip_network("2001:db8::1/128")
    assert parse_network("bogus") is None
    assert parse_network("10.0.0.0/33") is None
    assert parse_network("   ") is None
    assert parse_network(None) is None


def test_normalize_entries_parses_csv_newlines_and_dedupes() -> None:
    assert normalize_entries(" 10.0.0.0/8, 192.168.0.0/16\n127.0.0.1, 10.0.0.0/8, ::1 ") == (
        "10.0.0.0/8",
        "192.168.0.0/16",
        "127.0.0.1",
        "::1",
    )
    assert normalize_entries(["::1", "192.168.0.0/16"]) == ("::1", "192.168.0.0/16")


def test_normalize_entries_empty_inputs() -> None:
    assert normalize_entries(None) == ()
    assert normalize_entries("") == ()
    assert normalize_entries("  , \n ") == ()


def test_normalize_entries_canonicalizes() -> None:
    assert normalize_entries("10.1.2.3") == ("10.1.2.3",)
    assert normalize_entries("2001:DB8::1") == ("2001:db8::1",)
    assert normalize_entries("192.168.1.0/24") == ("192.168.1.0/24",)


@pytest.mark.parametrize(
    "invalid",
    [
        "*",
        "10.0.0.0/33",
        "10.0.0.0/255.255.0.0",
        "192.168.1.5/24",
        "10.0.0.256",
        "999.1.1.1",
        "https://proxy.example.test",
        "proxy.example.test:8080",
        "bad_host",
        "two words",
        "2001:db8::/129",
        "proxy.example.test",
        "localhost",
    ],
)
def test_normalize_entries_strict_rejects_invalid(invalid: str) -> None:
    with pytest.raises(ValueError):
        normalize_entries(invalid)


def test_normalize_entries_strict_rejects_non_strings() -> None:
    with pytest.raises(TypeError):
        normalize_entries([123])
    with pytest.raises(TypeError):
        normalize_entries(123)  # type: ignore[arg-type]


def test_normalize_entries_lenient_skips_invalid() -> None:
    assert normalize_entries(
        "10.0.0.0/8, bogus, *, 192.168.0.0/16",
        policy=InvalidEntryPolicy.SKIP,
    ) == ("10.0.0.0/8", "192.168.0.0/16")
    assert normalize_entries([7, "::1", None], policy=InvalidEntryPolicy.SKIP) == ("::1",)


def test_trusted_networks_empty_trusts_nothing() -> None:
    trusted = TrustedNetworks()
    assert trusted.entries == ()
    assert not trusted.trusts("127.0.0.1")
    assert not trusted.trusts(None)


def test_trusted_networks_exact_address_and_cidr() -> None:
    trusted = TrustedNetworks(["192.0.2.1", "10.0.0.0/8"])
    assert trusted.trusts("192.0.2.1")
    assert not trusted.trusts("192.0.2.2")
    assert trusted.trusts("10.1.2.3")
    assert not trusted.trusts("11.0.0.1")
    assert trusted.trusts(ipaddress.ip_address("10.9.9.9"))
    assert not trusted.trusts("bogus")


def test_trusted_networks_ipv6_and_mixed_families() -> None:
    trusted = TrustedNetworks(["2001:db8::/32", "10.0.0.0/8"])
    assert trusted.trusts("2001:db8::1")
    assert not trusted.trusts("2001:db9::1")
    assert trusted.trusts("10.0.0.1")
    assert not trusted.trusts("::1")


def test_trusted_networks_ipv4_mapped_ipv6_stays_ipv6() -> None:
    trusted = TrustedNetworks(["10.0.0.0/8"])
    assert trusted.trusts("10.0.0.1")
    # ipaddress does not coerce ::ffff:10.0.0.1 to IPv4, so it is not trusted.
    assert not trusted.trusts("::ffff:10.0.0.1")


def test_trusted_networks_zone_scoped_ipv6() -> None:
    trusted = TrustedNetworks(["fe80::/10"])
    assert trusted.trusts("fe80::1")
    assert trusted.trusts("fe80::1%eth0")


def test_trusted_networks_mixed_family_membership_does_not_raise() -> None:
    v6_only = TrustedNetworks(["2001:db8::/32"])
    assert not v6_only.trusts("10.0.0.1")
    v4_only = TrustedNetworks(["10.0.0.0/8"])
    assert not v4_only.trusts("2001:db8::1")


def test_trusted_networks_policies() -> None:
    with pytest.raises(ValueError):
        TrustedNetworks(["bogus"])
    lenient = TrustedNetworks(["bogus", "10.0.0.0/8"], policy=InvalidEntryPolicy.SKIP)
    assert lenient.entries == ("10.0.0.0/8",)
    assert lenient.trusts("10.0.0.1")


def test_trusted_networks_is_mutation_safe() -> None:
    source = ["10.0.0.0/8"]
    trusted = TrustedNetworks(source)
    source.append("192.168.0.0/16")
    assert trusted.entries == ("10.0.0.0/8",)
    assert isinstance(trusted.entries, tuple)
    assert not trusted.trusts("192.168.1.1")


def test_trusted_networks_compilation_is_cached_and_value_equal() -> None:
    first = TrustedNetworks(["10.0.0.0/8"])
    second = TrustedNetworks(["10.0.0.0/8"])
    assert first == second
    assert hash(first) == hash(second)
    assert first._networks is second._networks
