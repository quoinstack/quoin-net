# AGENTS.md

## Purpose

Quoin is the ecosystem's shared, framework-free request-trust library
(distribution `quoin-net`, import package `quoin_net`). Six host apps
currently pin `quoin-net==0.1.0` (the published PyPI release) as an
exact-pinned dependency; this repo stays standalone and never imports a host.

## Repository layout

- `src/quoin_net/` -- the typed import package (`py.typed`):
  `addresses`, `forwarded`, `hosts`, `asgi`.
- `tests/` -- pytest suite, including the host conformance fixture table
  (`tests/fixtures/host_conformance.json`) and raw-ASGI adapter tests.
- `pyproject.toml` -- project metadata, uv build backend, ruff/mypy/pytest
  and coverage configuration. `uv.lock` is committed and generated.
- `.github/workflows/ci.yml` -- reusable CI (also called by the publish gate).
- `.github/workflows/publish.yml` -- tag-gated Trusted Publishing to PyPI.

## Commands

- Lock (offline when needed): `uv lock` / `uv lock --offline`
- Install locked: `uv sync --frozen`
- Tests with branch coverage (floor 90%): `uv run pytest`
- Lint: `uv run ruff check .`
- Format check: `uv run ruff format --check .` (write: `uv run ruff format .`)
- Type check (strict): `uv run mypy`
- Build: `uv build` (inspect `dist/` for forbidden files)
- Everything before a commit: `uv lock --check`, `uv sync --frozen`,
  `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy`,
  `uv run pytest`, `uv build`

## Conventions

- `requires-python >= 3.14`; zero runtime dependencies -- standard library
  only (`ipaddress`, `dataclasses`, `enum`, `functools`, `re`,
  `urllib.parse`). Never import FastAPI, Starlette, SQLAlchemy, Pydantic or
  any host.
- No default trusted proxy, no environment read, no logging. Hosts own trust
  defaults, settings storage and diagnostics (ADR 0009/EAB-43).
- Never trust an unconfigured peer. Forwarded headers are honoured only when
  the direct peer matches a configured entry.
- Invalid-hop and entry policies are explicit parameters, never hidden
  fallbacks: `InvalidHopPolicy.PEER` (poison the header) and
  `InvalidHopPolicy.HOP` (first bad hop is the client);
  `InvalidEntryPolicy.RAISE` and `InvalidEntryPolicy.SKIP`.
- The ASGI adapter uses scope dicts only. Keep it free of Starlette/FastAPI
  types so every host can use it.
- Tests are behavioral and meaningful: every new branch gets a test, not just
  a coverage hit. Conformance cases cite the host file they came from.
- `uv.lock` is generated: change dependency ranges in `pyproject.toml`, then
  re-lock; never hand-edit it. `.env` files and secrets are never committed.
- Cross-app behavior follows the ecosystem hub's `docs/principles.md`
  (ADR 0011): standalone first, integrate only at the edge over a public
  contract.
- Distribution follows ADR 0012/ADR 0019: public PyPI via Trusted Publishing
  only, tag `quoin-net-v<version>` gated on `pyproject.toml`, protected
  `pypi-quoin-net` environment, no long-lived tokens.
