# Copyright 2024-2026 The DNS-AID Authors
# SPDX-License-Identifier: Apache-2.0

"""Vectors the Python client does not pass yet, each with its open issue.

This is the only place a failure is accepted, and it is exact: the listed
checks must fail and no others. A fix, a partial fix or a new regression all
turn the test red until the entry is updated or removed. The vectors
themselves always state the requirement, never the current behaviour.

``pytest --runxfail`` ignores this list and shows every failure as a failure.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class KnownFailure:
    """Why a vector fails today, and which of its checks do."""

    issue: int
    checks: frozenset[str]
    reason: str


def _group(issue: int, checks: str, reason: str, *vectors: str) -> dict[str, KnownFailure]:
    return dict.fromkeys(vectors, KnownFailure(issue, frozenset(checks.split()), reason))


KNOWN_FAILURES: dict[str, KnownFailure] = {
    **_group(
        359,
        "decision",
        "discover() returns the same empty result for a failed lookup as for no record",
        "s1-servfail",
        "s1-bogus",
        "s1-timeout",
        "s1-failure-legacy-name",
        "s1-protected-servfail",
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
        "decision http",
        "TLS authenticates the TargetName, so a host with its own valid certificate is accepted",
        "s2-substituted-target",
        "s2-substituted-alias",
    ),
    **_group(
        361,
        "decision tls_name",
        "TLS authenticates the TargetName, so a certificate for the agent's own name is refused",
        "s2-delegated-original-certificate",
    ),
    **_group(
        361,
        "tls_name",
        "SNI carries the TargetName, so the session is authenticated for the wrong name",
        "s2-delegated-sni",
    ),
    **_group(
        361,
        "agents http",
        "the descriptor is fetched from, and authenticated as, the TargetName",
        "s2-substituted-descriptor",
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
