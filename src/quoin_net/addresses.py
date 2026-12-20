"""IPv4/IPv6/CIDR parsing, normalization and the cached trusted matcher.

The module is deliberately framework-free: only :mod:`ipaddress` and the
standard library are used, and nothing here reads settings or environment
variables. Hosts decide where entries come from and whether an invalid entry
is fatal.

Address-family handling is exactly :mod:`ipaddress`'s: an IPv4-mapped IPv6
address (``::ffff:10.0.0.1``) stays IPv6 and does not match an IPv4 network,
while a zone-scoped IPv6 address (``fe80::1%eth0``) parses with its zone and
matches its IPv6 network.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from functools import lru_cache

type IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class InvalidEntryPolicy(StrEnum):
    """What to do with an entry that is not an IP address or CIDR network."""

    RAISE = "raise"
    SKIP = "skip"


@lru_cache(maxsize=1024)
def parse_ip(value: str | None) -> IpAddress | None:
    """Parse one IP address, or return ``None``.

    Surrounding whitespace is ignored. Bounded caching keeps repeated proxy
    hops cheap without letting hostile header values grow memory without
    limit.
    """
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def parse_network(value: str | None) -> IpNetwork | None:
    """Parse one network entry, or return ``None``.

    A bare address becomes its host route (`/32` or `/128`) and host bits
    in a CIDR are accepted and masked, matching how a matcher treats a
    configured range.
    """
    if not value:
        return None
    candidate = value.strip()
    if not candidate:
        return None
    try:
        return ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        return None


def _normalize_entry(raw: object, *, strict: bool) -> str:
    if not isinstance(raw, str):
        raise TypeError("trusted entries must be strings")
    entry = raw.strip()
    if not entry:
        return ""
    if entry == "*":
        raise ValueError("trusted entries may not contain wildcard '*'")
    if any(char.isspace() for char in entry):
        raise ValueError("trusted entries must be IP addresses or CIDR ranges")
    if "/" in entry:
        prefix = entry.rsplit("/", 1)[1]
        if not prefix.isdigit():
            raise ValueError("trusted entries must be IP addresses or CIDR ranges")
        try:
            network = ipaddress.ip_network(entry, strict=strict)
        except ValueError:
            raise ValueError("trusted entries must be IP addresses or CIDR ranges") from None
        return str(network)
    try:
        return str(ipaddress.ip_address(entry))
    except ValueError:
        raise ValueError("trusted entries must be IP addresses or CIDR ranges") from None


def normalize_entries(
    value: str | Iterable[object] | None,
    *,
    policy: InvalidEntryPolicy = InvalidEntryPolicy.RAISE,
) -> tuple[str, ...]:
    """Normalize configured trusted entries into a canonical tuple.

    Accepts a comma/newline separated string or an iterable of entries.
    Blank entries are ignored, canonical text is de-duplicated and the
    original order is preserved. Under :attr:`InvalidEntryPolicy.RAISE` an
    invalid entry raises; under :attr:`InvalidEntryPolicy.SKIP` it is dropped
    (no logging: the host owns diagnostics).
    """
    if value is None:
        return ()
    if isinstance(value, str):
        items: Iterable[object] = value.replace("\r", ",").replace("\n", ",").split(",")
    else:
        items = value
    strict = policy is InvalidEntryPolicy.RAISE
    normalized: list[str] = []
    seen: set[str] = set()
    for item in items:
        try:
            entry = _normalize_entry(item, strict=strict)
        except TypeError, ValueError:
            if policy is InvalidEntryPolicy.RAISE:
                raise
            continue
        if entry and entry not in seen:
            seen.add(entry)
            normalized.append(entry)
    return tuple(normalized)


@lru_cache(maxsize=32)
def _compile(entries: tuple[str, ...]) -> tuple[frozenset[IpAddress], tuple[IpNetwork, ...]]:
    addresses: set[IpAddress] = set()
    networks: list[IpNetwork] = []
    for entry in entries:
        if "/" in entry:
            networks.append(ipaddress.ip_network(entry, strict=True))
        else:
            addresses.add(ipaddress.ip_address(entry))
    return frozenset(addresses), tuple(networks)


@dataclass(frozen=True, slots=True, init=False)
class TrustedNetworks:
    """Immutable compiled matcher for one normalized entry tuple.

    Compilation is cached by the normalized entry tuple, so constructing the
    same matcher repeatedly (for example on every settings refresh) reuses the
    parsed networks. The matcher never mutates and holds no reference to the
    caller's input container.
    """

    entries: tuple[str, ...]
    _addresses: frozenset[IpAddress] = field(repr=False)
    _networks: tuple[IpNetwork, ...] = field(repr=False)

    def __init__(
        self,
        entries: str | Iterable[object] | None = (),
        *,
        policy: InvalidEntryPolicy = InvalidEntryPolicy.RAISE,
    ) -> None:
        normalized = normalize_entries(entries, policy=policy)
        addresses, networks = _compile(normalized)
        object.__setattr__(self, "entries", normalized)
        object.__setattr__(self, "_addresses", addresses)
        object.__setattr__(self, "_networks", networks)

    def trusts(self, value: str | IpAddress | None) -> bool:
        """Return whether *value* is a configured address or inside a range."""
        if value is None:
            return False
        if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            address: IpAddress = value
        else:
            parsed = parse_ip(value)
            if parsed is None:
                return False
            address = parsed
        if address in self._addresses:
            return True
        return any(address in network for network in self._networks)


__all__ = [
    "InvalidEntryPolicy",
    "IpAddress",
    "IpNetwork",
    "TrustedNetworks",
    "normalize_entries",
    "parse_ip",
    "parse_network",
]
