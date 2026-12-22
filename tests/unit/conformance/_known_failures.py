# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Vectors the Python client does not pass yet, each with its open issue.

A known failure is accepted only while the client behaves *exactly* as
recorded. Two things are compared:

- the checks that fail, listed here with the reason, and
- everything the client did: agents, DNS queries, name lookups, connections,
  ClientHellos and requests, recorded per case in ``known_failures.json``.

So a second bug cannot hide behind the first one, even when it breaks the same
check or a check the vector does not have. A fix, a partial fix and a new
regression all turn the test red until the entry is reviewed.

The vectors themselves always state the requirement, never this behaviour.
``pytest --runxfail`` ignores the list and shows every failure as a failure.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

RECORDED: dict[str, dict[str, Any]] = json.loads(
    Path(__file__).with_name("known_failures.json").read_text(encoding="utf-8")
)


class NonConformanceError(AssertionError):
    """The client broke a vector's requirement."""


class UnexpectedBehaviourError(Exception):
    """A known failure no longer looks the way it was recorded.

    Not an ``AssertionError``, and never expected: xfail must not swallow it.
    """


@dataclass(frozen=True)
class KnownFailure:
    """Why a vector fails today, and which of its checks do."""

    issue: int
    checks: frozenset[str]
    reason: str


def verdict(
    case_id: str,
    known: KnownFailure | None,
    problems: Mapping[str, str],
    observed: Mapping[str, Any],
    recorded: Mapping[str, Any] | None,
) -> None:
    """Raise unless the client conforms.

    Raises:
        NonConformanceError: it does not, exactly as recorded if it is a known failure.
        UnexpectedBehaviourError: a known failure that changed.
    """
    if not problems:
        return
    if known is not None:
        changes = []
        if set(problems) != known.checks:
            changes.append(f"failing checks are {sorted(problems)}, listed {sorted(known.checks)}")
        if recorded is None:
            changes.append("nothing is recorded for this case")
        else:
            changes += [
                f"{key}: now {observed.get(key)!r}, recorded {recorded.get(key)!r}"
                for key in sorted({*observed, *recorded})
                if observed.get(key) != recorded.get(key)
            ]
        if changes:
            raise UnexpectedBehaviourError(
                f"known failure #{known.issue} changed: {'; '.join(changes)}\n"
                f"If this is intended, record: {json.dumps({case_id: observed})}"
            )
    raise NonConformanceError("; ".join(f"[{k}] {v}" for k, v in problems.items()))


def _group(issue: int, checks: str, reason: str, *vectors: str) -> dict[str, KnownFailure]:
    return dict.fromkeys(vectors, KnownFailure(issue, frozenset(checks.split()), reason))


KNOWN_FAILURES: dict[str, KnownFailure] = {
    **_group(
        359,
        "decision",
        "discover() returns the same empty result for a failed lookup as for no record",
        "s1-servfail",
        "s1-resolver-reported-bogus",
        "s1-timeout",
        "s1-failure-legacy-name",
        "s1-protected-servfail",
        "s1-protected-resolver-reported-bogus",
        "s1-protected-timeout",
        "s1-protected-untrusted-resolver",
        "s1-index-partial-failure",
        "s4-txt-after-servfail",
        "s4-txt-after-timeout",
    ),
    **_group(
        359,
        "decision agents dns",
        "a failed index lookup is read as 'no index', and common names are probed (also #360)",
        "s1-index-servfail",
    ),
    **_group(
        359,
        "agents",
        "TXT capabilities= fills in for a pinned descriptor that could not be fetched",
        "s4-pinned-descriptor-unreachable",
    ),
    **_group(
        361,
        "decision http sni host certificate",
        "TLS authenticates the TargetName, so a host with its own valid certificate is accepted",
        "s2-substituted-target",
        "s2-substituted-alias",
    ),
    **_group(
        361,
        "decision http sni",
        "TLS authenticates the TargetName, so a certificate for the agent's own name is refused",
        "s2-delegated-original-certificate",
    ),
    **_group(
        361,
        "sni host certificate",
        "SNI and Host carry the TargetName, so the call goes to the wrong origin",
        "s2-delegated-sni",
    ),
    **_group(
        361,
        "sni host",
        "as above, with a certificate that happens to cover both names",
        "s2-delegated-both-names",
    ),
    **_group(
        361,
        "agents http sni host certificate",
        "the descriptor is fetched from, and authenticated as, the TargetName",
        "s2-substituted-descriptor",
    ),
    **_group(
        361,
        "agents http sni",
        "TLS authenticates the TargetName, so the agent's own descriptor is refused",
        "s2-delegated-descriptor",
    ),
    **_group(
        335,
        "decision",
        "a record with an unknown bap is labelled with the protocol asked for (fix in #348)",
        "s3-unknown-mcp",
        "s3-unknown-a2a",
        "s3-unknown-lookalike",
        "s3-unknown-not-a-stand-in",
    ),
    **_group(
        335,
        "agents",
        "a record with an unknown bap is labelled with the index entry's protocol (fix in #348)",
        "s3-unknown-indexed",
    ),
    **_group(
        360,
        "decision agents dns",
        "without an index, ten hard-coded names are probed and reported",
        "s5-wildcard-no-index",
        "s5-common-name-no-index",
    ),
    **_group(
        322,
        "decision http",
        "a malformed well-known is stripped, the record kept, and default paths are probed",
        "s6-empty",
        "s6-zero-length-entry",
        "s6-truncated-entry",
        "s6-trailing-octet",
        "s6-undecodable",
        "s6-undecodable-entry",
        "s6-traversal",
        "s6-encoded-traversal",
        "s6-query",
        "s6-plain-string-traversal",
    ),
    **_group(
        322,
        "decision http",
        "a leading slash is accepted inside a length-prefixed entry",
        "s6-leading-slash-entry",
    ),
    **_group(
        322,
        "decision http",
        "the first valid suffix is used and the invalid one ignored",
        "s6-list-with-bad-entry",
    ),
    **_group(
        322,
        "agents",
        "a record with a malformed well-known is kept and selected",
        "s6-malformed-beside-valid",
    ),
    **_group(
        322,
        "decision",
        "one malformed record does not invalidate its RRset (RFC 9460 section 2.2)",
        "s6-malformed-rrset",
    ),
    **_group(
        322,
        "http",
        "an empty value on an index pointer reads as absent, and the default catalog is fetched",
        "s6-index-empty",
    ),
    **_group(
        322,
        "agents http",
        "the validator allows one path segment, so a valid nested suffix is refused "
        "(not filed separately)",
        "s6-nested-suffix",
    ),
}
