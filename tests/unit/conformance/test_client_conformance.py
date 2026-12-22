# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Client trust conformance: run every portable vector against this client (#364)."""

from __future__ import annotations

import collections
import copy
import json
from pathlib import Path
from typing import Any

import dns.asyncquery
import jsonschema
import pytest

from . import _vectors
from ._bench import Bench, judge, missing_keys
from ._known_failures import KNOWN_FAILURES, RECORDED, NonConformanceError, verdict
from ._tls import CertificateAuthority
from ._vectors import Case, iter_cases, load_documents, schema_validator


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


@pytest.mark.parametrize("case", _params())
async def test_vector(
    case: Case,
    authorities: tuple[CertificateAuthority, CertificateAuthority],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing = missing_keys(case)
    if missing:
        pytest.skip(f"no SvcParamKey number assigned or read yet for {missing} (#319)")
    seen = await Bench(case, monkeypatch, *authorities).run()
    verdict(
        case.id,
        KNOWN_FAILURES.get(case.vector["id"]),
        judge(case, seen),
        seen.fingerprint(),
        RECORDED.get(case.id),
    )


def test_dns_over_https_is_available() -> None:
    """The protected-DNS vectors need it, and must not turn into silent failures."""
    assert dns.asyncquery.have_doh, "install the dev extra: it has what dnspython needs for this"


# --- the vectors themselves -------------------------------------------------


def test_the_schema_rejects_mistakes() -> None:
    """Loading already validates every file. This checks that validation has teeth."""
    validator = schema_validator()
    document = copy.deepcopy(load_documents()[0])
    assert validator.is_valid(document)
    mistakes: list[tuple[tuple[str | int, ...], Any]] = [
        (("vectors", 0, "expect", "decison"), "found"),
        (("vectors", 0, "expect", "decision"), "fine"),
        (("vectors", 0, "dns", "records", 0, "priority"), "1"),
        (("vectors", 0, "unreachable"), ["edge.example.net"]),
        (("vectors", 0, "basis"), []),
        (("vectors", 0, "expect", "reached"), {}),
        (("vectors", 0, "expect", "reached"), {"queries": []}),
        (("vectors", 0, "expect", "reached", "or_refused"), True),  # nothing to stand in for
        (("vectors", 0, "expect", "decision"), "rejected"),  # needs a connection or handshake
        (("format",), "dns-aid-client-conformance/2"),
    ]
    for path, value in mistakes:
        broken = copy.deepcopy(document)
        node: Any = broken
        for step in path[:-1]:
            node = node[step]
        node[path[-1]] = value
        assert not validator.is_valid(broken), path


def test_a_file_that_breaks_the_schema_does_not_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    document = copy.deepcopy(load_documents()[0])
    (tmp_path / "schema.json").write_bytes((_vectors.VECTOR_DIR / "schema.json").read_bytes())
    monkeypatch.setattr(_vectors, "VECTOR_DIR", tmp_path)
    load = load_documents.__wrapped__  # without the cache
    with pytest.raises(FileNotFoundError):
        load()
    (tmp_path / "s1-x.json").write_text(json.dumps(document), encoding="utf-8")
    assert load() == [document]
    del document["vectors"][0]["expect"]["decision"]
    (tmp_path / "s1-x.json").write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(jsonschema.ValidationError):
        load()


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


def test_every_known_failure_case_is_recorded_and_nothing_else() -> None:
    expected = {c.id for c in iter_cases() if c.vector["id"] in KNOWN_FAILURES}
    assert set(RECORDED) == expected
