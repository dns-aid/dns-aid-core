# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Client trust conformance: run every portable vector against this client (#364)."""

from __future__ import annotations

import collections
import json
from typing import Any

import dns.asyncquery
import pytest

from ._bench import Bench, judge, missing_keys
from ._known_failures import KNOWN_FAILURES
from ._tls import CertificateAuthority
from ._vectors import FORMAT, VECTOR_DIR, Case, iter_cases, load_documents


class NonConformanceError(AssertionError):
    """The client broke a vector's requirement."""


@pytest.fixture(scope="module")
def authorities(
    tmp_path_factory: pytest.TempPathFactory,
) -> tuple[CertificateAuthority, CertificateAuthority]:
    """A CA the client trusts, and one it does not."""
    directory = tmp_path_factory.mktemp("conformance-ca")
    return (
        CertificateAuthority(directory, "trusted"),
        CertificateAuthority(directory, "untrusted"),
    )


def _params() -> list[Any]:
    params = []
    for case in iter_cases():
        marks = []
        known = KNOWN_FAILURES.get(case.vector["id"])
        if known is not None:
            reason = f"#{known.issue}: {known.reason}"
            marks.append(pytest.mark.xfail(raises=NonConformanceError, strict=True, reason=reason))
        params.append(pytest.param(case, id=case.id, marks=marks))
    return params


def _skip_if_not_applicable(case: Case) -> None:
    missing = missing_keys(case)
    if missing:
        pytest.skip(f"no SvcParamKey number assigned or read yet for {missing} (#319)")
    transport = case.vector.get("trust", {}).get("resolver_transport")
    if transport == "doh" and not dns.asyncquery.have_doh:
        pytest.skip("DNS over HTTPS needs dnspython[doh], which dns-aid does not install (#359)")


@pytest.mark.parametrize("case", _params())
async def test_vector(
    case: Case,
    authorities: tuple[CertificateAuthority, CertificateAuthority],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _skip_if_not_applicable(case)
    bench = Bench(case, monkeypatch, *authorities)
    seen = await bench.run()
    problems = judge(case, seen, await bench.baseline(seen))

    known = KNOWN_FAILURES.get(case.vector["id"])
    if known is not None and problems and set(problems) != known.checks:
        # Not NonConformanceError on purpose: xfail must not swallow a change.
        raise AssertionError(
            f"known failure #{known.issue} changed: listed {sorted(known.checks)}, got {problems}"
        )
    if problems:
        raise NonConformanceError("; ".join(f"[{k}] {v}" for k, v in problems.items()))


# --- the vectors themselves -------------------------------------------------


def test_vectors_match_the_schema() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((VECTOR_DIR / "schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    for document in load_documents():
        errors = [f"{e.json_path}: {e.message}" for e in validator.iter_errors(document)]
        assert not errors, (document["scenario"], errors)
        assert document["format"] == FORMAT


def test_vector_ids_are_unique_and_named_after_their_scenario() -> None:
    ids = [(d["scenario"], v["id"]) for d in load_documents() for v in d["vectors"]]
    assert len({i for _, i in ids}) == len(ids)
    assert all(i.startswith(f"{scenario.lower()}-") for scenario, i in ids)


def test_every_scenario_has_controls_this_client_passes() -> None:
    """A client that rejects everything, or accepts everything, must not look good."""
    live: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    for case in iter_cases():
        if case.vector["id"] not in KNOWN_FAILURES and not missing_keys(case):
            live[case.scenario][case.vector["control"]] += 1
    assert set(live) == {"S1", "S2", "S3", "S4", "S5", "S6"}
    for scenario, controls in live.items():
        assert controls["positive"] and controls["negative"], (scenario, controls)


def test_known_failures_name_a_vector_and_one_of_its_issues() -> None:
    vectors = {v["id"]: v for d in load_documents() for v in d["vectors"]}
    for vector_id, known in KNOWN_FAILURES.items():
        assert known.issue in vectors[vector_id]["issues"], vector_id
        assert known.checks, vector_id
