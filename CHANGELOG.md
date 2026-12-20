# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-20

### Added

- `TrustedNetworks`: immutable cached matcher over normalized IPv4/IPv6
  addresses and CIDR ranges, with strict or lenient entry policy.
- `normalize_entries`, `parse_ip` and `parse_network`.
- `resolve`, `resolve_client` and `resolve_scheme`: right-to-left
  forwarded-chain walk behind trusted peers, explicit invalid-hop policies
  (`PEER`, `HOP`), hop formats (`IP`, `HOST_PORT`) and scheme policies
  (`WHOLE`, `FIRST`, `ALIGNED`).
- Host/Origin helpers: `parse_host`, `host_header_is_safe`,
  `host_matches`, `origin_tuple`, `origin_matches`, `origin_allowed`.
- Raw-ASGI adapters: `apply_forwarded_headers`, `ProxyHeadersMiddleware`
  and `HostOriginMiddleware` (no framework import).
- Host conformance fixture table derived from Dispatch, Ampy3, mcp-gateway
  and Plogger behavior, including invalid hops, IPv6 chains, bracketed Hosts,
  default ports and origin cases. Configuration rows record each host's real
  output (lenient hosts keep duplicates/raw text; only Plogger matches the
  package's canonical normalization).
