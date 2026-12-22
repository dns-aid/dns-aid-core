# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Load the portable client conformance vectors.

The format is documented in ``tests/fixtures/client_conformance/README.md``
and defined by ``schema.json`` next to it. This module only expands the
symbolic parts (binding type, answer order) into concrete test cases.
"""

from __future__ import annotations

import functools
import itertools
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema

VECTOR_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "client_conformance"
FORMAT = "dns-aid-client-conformance/1"

# Record type placeholder for "the service binding RR", SVCB or HTTPS.
BINDING = "BINDING"


@dataclass(frozen=True)
class Case:
    """One vector under one binding type and one answer order."""

    vector: dict[str, Any]
    scenario: str
    binding: str
    order: tuple[int, ...]

    @property
    def id(self) -> str:
        """Pytest id: vector id, then the variant when there is more than one."""
        parts = [self.vector["id"]]
        if len(self.vector.get("bindings", ["SVCB"])) > 1:
            parts.append(self.binding)
        if self.vector.get("answer_orders") == "all":
            parts.append("order" + "".join(map(str, self.order)))
        return "-".join(parts)

    def records(self) -> list[dict[str, Any]]:
        """The zone records with binding type and answer order applied."""
        records = self.vector["dns"]["records"]
        services = [r for r in records if r["type"] == BINDING]
        ordered = iter([services[i] for i in self.order])
        return [
            {**next(ordered), "type": self.binding} if r["type"] == BINDING else r for r in records
        ]

    def outcomes(self) -> list[dict[str, Any]]:
        """The forced resolver outcomes with the binding type applied."""
        return [
            {**o, "type": self.binding} if o["type"] == BINDING else o
            for o in self.vector["dns"].get("outcomes", [])
        ]

    def reached_queries(self) -> list[tuple[str, str | None]]:
        """``(name, type)`` of each query that must be seen; type ``None`` is any."""
        return [
            (q["name"], self.binding if q.get("type") == BINDING else q.get("type"))
            for q in self.vector["expect"]["reached"].get("queries", [])
        ]


def schema_validator() -> jsonschema.Draft202012Validator:
    """The validator for ``schema.json``, which is itself checked first."""
    schema = json.loads((VECTOR_DIR / "schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
    )


@functools.cache
def load_documents() -> list[dict[str, Any]]:
    """Every vector file, in name order. A file that breaks the schema does not load."""
    validator = schema_validator()
    documents = []
    for path in sorted(VECTOR_DIR.glob("s[0-9]-*.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        validator.validate(document)
        documents.append(document)
    if not documents:
        raise FileNotFoundError(f"no conformance vectors in {VECTOR_DIR}")
    return documents


def iter_cases() -> Iterator[Case]:
    """Every (vector, binding, answer order) combination."""
    for document in load_documents():
        for vector in document["vectors"]:
            count = sum(r["type"] == BINDING for r in vector["dns"]["records"])
            identity = tuple(range(count))
            orders = (
                list(itertools.permutations(identity))
                if vector.get("answer_orders") == "all"
                else [identity]
            )
            for binding in vector.get("bindings", ["SVCB"]):
                for order in orders:
                    yield Case(vector, document["scenario"], binding, order)
