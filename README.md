# quoin-net

Framework-free request-trust primitives shared by the ecosystem's Python
applications: trusted-proxy matching, client-IP and forwarded-scheme
resolution, Host parsing and Origin matching, plus optional raw-ASGI
adapters. It is a plain standard-library library (`ipaddress` for address
math): no web framework, settings object, environment variable, database or
logging configuration is imported, and hosts keep their trust defaults,
settings storage, allowlists and HTTP policy.

## Status

Published to PyPI: `quoin-net` 0.1.0
(<https://pypi.org/project/quoin-net/0.1.0/>). Install it with
`pip install quoin-net` (or `uv add quoin-net`). Releases are cut from the
`quoin-net-v<version>` tag and published by Trusted Publishing from the
protected `pypi-quoin-net` environment; six host apps currently pin
`quoin-net==0.1.0`.

## Links

- Source, issues and releases: <https://github.com/quoinstack/quoin-net>
- Changelog: [CHANGELOG.md](CHANGELOG.md)

## Quick start

```powershell
uv sync --frozen
uv run pytest
```

Resolve a request behind a trusted proxy:

```python
from quoin_net import InvalidHopPolicy, TrustedNetworks, resolve

trusted = TrustedNetworks(["10.0.0.0/8", "2001:db8::/32"])
result = resolve(
    peer="10.0.0.5",
    forwarded_for="9.9.9.9, 198.51.100.7",
    forwarded_proto="https",
    trusted=trusted,
    invalid_hop=InvalidHopPolicy.PEER,
)
assert result.client_ip == "198.51.100.7"
assert result.scheme == "https"
```

## Layout

- `src/quoin_net/` -- the typed import package (`py.typed`).
  - `addresses.py` -- IP/CIDR parsing, entry normalization,
    `TrustedNetworks` (cached immutable matcher).
  - `forwarded.py` -- `resolve`, `resolve_client`, `resolve_scheme`,
    `InvalidHopPolicy`, `HopFormat`, `SchemePolicy`, `ResolvedRequest`.
  - `hosts.py` -- `parse_host`, `host_header_is_safe`, `host_matches`,
    `origin_tuple`, `origin_matches`, `origin_allowed`.
  - `asgi.py` -- `apply_forwarded_headers`, `ProxyHeadersMiddleware`,
    `HostOriginMiddleware` (scope dicts only).
- `tests/` -- unit tests, the host conformance fixture table and ASGI
  adapter tests.
- `.github/workflows/` -- CI and the tag-gated Trusted Publishing workflow.

## Configuration

None. There are no environment variables, no defaults for trusted proxies
and no global state: callers pass the entry list, matcher and policy values
explicitly, and nothing is logged by this package. A host's settings source
and refresh policy stay in the host (ADR 0009/EAB-43).

## Ecosystem integration

Optional and additive. Sibling apps consume a published release as an
exact pin (ADR 0012) and adopt it one at a time (ADR 0003); six hosts
currently pin `quoin-net==0.1.0`. Nothing here imports a sibling repository
or requires one. The package reproduces each host's current decisions in
the conformance table before any host is changed.

## Verification

The checks CI runs (see `AGENTS.md` for the authoritative commands):
`uv lock --check`, `uv sync --frozen`, `ruff check`, `ruff format --check`,
`mypy` (strict), `pytest` with branch coverage at or above 90%, and
`uv build` plus a wheel/sdist content inspection.

## License

MIT -- see `LICENSE`.
