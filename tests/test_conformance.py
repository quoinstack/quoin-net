"""Host conformance table: each app's current decisions are reproduced.

Every expected value in `tests/fixtures/host_conformance.json` was derived
read-only from the host source named in that file's provenance block. The
test drives the package with the host's documented policy so a change in
either the table or the implementation is visible.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from quoin_net import (
    HopFormat,
    InvalidEntryPolicy,
    InvalidHopPolicy,
    SchemePolicy,
    TrustedNetworks,
    host_header_is_safe,
    normalize_entries,
    origin_allowed,
    origin_matches,
    origin_tuple,
    resolve,
)

FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "host_conformance.json").read_text(encoding="utf-8")
)
TRUSTED = TrustedNetworks(FIXTURE["trusted_proxies"])
HOSTS = ("dispatch", "ampy3", "mcp-gateway", "plogger")


def _proxy_policy(host: str) -> dict[str, Any]:
    raw = FIXTURE["host_policies"][host]
    return {
        "invalid_hop": InvalidHopPolicy(raw["invalid_hop"]),
        "hop_format": HopFormat(raw["hop_format"]),
        "scheme_policy": SchemePolicy(raw["scheme_policy"]),
    }


@pytest.mark.parametrize(
    "case", FIXTURE["client_cases"], ids=[case["name"] for case in FIXTURE["client_cases"]]
)
def test_client_ip_conformance(case: dict[str, Any]) -> None:
    for host in HOSTS:
        expected = case["hosts"][host]
        result = resolve(
            case["peer"],
            case.get("forwarded_for"),
            case.get("forwarded_proto"),
            TRUSTED,
            **_proxy_policy(host),
        )
        assert result.client_ip == expected["client_ip"], host
        assert result.client_port == expected["client_port"], host
        if "scheme" in expected:
            assert result.scheme == expected["scheme"], host


@pytest.mark.parametrize(
    "case", FIXTURE["config_cases"], ids=[case["name"] for case in FIXTURE["config_cases"]]
)
def test_entry_configuration_conformance(case: dict[str, Any]) -> None:
    # Host rows are the recorded per-host outputs; only Plogger's strict
    # normalizer is claimed to match quoin exactly. Lenient hosts keep their
    # own duplicate/raw behavior (see the case notes).
    for host in HOSTS:
        expected = case["hosts"][host]
        assert expected == "raise" or isinstance(expected, list), host
    probe = case["quoin"]
    assert (
        list(normalize_entries(case["entries"], policy=InvalidEntryPolicy(probe["policy"])))
        == probe["entries"]
    )
    if case["hosts"]["plogger"] == "raise":
        with pytest.raises((TypeError, ValueError)):
            normalize_entries(case["entries"], policy=InvalidEntryPolicy.RAISE)
    else:
        assert (
            list(normalize_entries(case["entries"], policy=InvalidEntryPolicy.RAISE))
            == case["hosts"]["plogger"]
        )


@pytest.mark.parametrize(
    "case",
    FIXTURE["host_header_cases"],
    ids=[f"host-{index}" for index in range(len(FIXTURE["host_header_cases"]))],
)
def test_host_header_predicate_conformance(case: dict[str, Any]) -> None:
    # Dossier app/main.py and Plogger app/main.py share this predicate.
    assert host_header_is_safe(case["value"]) is case["safe"]


@pytest.mark.parametrize(
    "case", FIXTURE["origin_cases"], ids=[case["name"] for case in FIXTURE["origin_cases"]]
)
def test_origin_conformance(case: dict[str, Any]) -> None:
    assert origin_matches(case["origin"], case["host"], default_ports=True) is case["dispatch"]
    assert (
        origin_matches(case["origin"], case["host"], default_ports=False, allow_missing=True)
        is case["plogger"]
    )

    if not case["origin"]:
        ampy3 = True
    else:
        normalized = origin_tuple(case["origin"])
        candidates: set[tuple[str, str, int]] = set()
        if case["host"]:
            scheme = "https" if case["url_scheme"] in ("https", "wss") else "http"
            host_origin = origin_tuple(f"{scheme}://{case['host']}")
            if host_origin is not None:
                candidates.add(host_origin)
        ampy3 = normalized is not None and normalized in candidates
    assert ampy3 is case["ampy3"]

    gateway = True if not case["origin"] else case["origin"] in case["gateway_origins"]
    assert gateway is case["gateway_allowed"]
    assert origin_allowed(case["origin"], case["gateway_origins"]) is case["gateway_normalized"]
