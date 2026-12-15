"""The Finding type and helpers shared by the rules."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from govscan.models import Classification, GranteeType, Platform, Severity

# Evidence values are JSON-safe: strings, booleans, None, and lists of strings. They name
# datasets, columns, labels, principals and dates; they never hold data values (principle 9).
Evidence = dict[str, Any]


@dataclass(frozen=True)
class Finding:
    """One proposed governance risk, with the evidence a reviewer needs to verify it."""

    rule: str
    subject: tuple[str, ...]
    severity: Severity
    summary: str
    evidence: Evidence
    remediation: str

    @property
    def id(self) -> str:
        """Stable ID from the rule and subject only, so triage decisions survive re-runs."""
        digest = hashlib.sha256("|".join((self.rule, *self.subject)).encode("utf-8")).hexdigest()
        return f"{self.rule}-{digest[:8]}"

    @property
    def subject_text(self) -> str:
        """The subject in readable form, shown next to the ID."""
        if len(self.subject) == 1:
            return self.subject[0]
        principal, dataset = self.subject
        return f"{principal} on {dataset}"


def base_severity(level: Classification) -> Severity:
    """Severity by effective classification for R1 and R2 (ADR 0004)."""
    return {
        Classification.INTERNAL: Severity.LOW,
        Classification.CONFIDENTIAL: Severity.MEDIUM,
        Classification.RESTRICTED: Severity.HIGH,
    }[level]


def access_paths(platform: Platform) -> dict[tuple[str, str], tuple[str, ...]]:
    """Every (principal, dataset) with access, mapped to the paths that give it.

    A path is "direct" or "role:<name>". Grants dated after the as-of date are ignored, as access
    events are, so a scan describes the platform as it stood on that date.
    """
    members: dict[str, list[str]] = defaultdict(list)
    for m in platform.memberships:
        members[m.role].append(m.principal_id)

    paths: dict[tuple[str, str], set[str]] = defaultdict(set)
    for grant in platform.grants:
        if grant.granted_date > platform.config.as_of:
            continue
        if grant.grantee_type is GranteeType.PRINCIPAL:
            paths[(grant.grantee, grant.dataset)].add("direct")
        else:
            for principal in members[grant.grantee]:
                paths[(principal, grant.dataset)].add(f"role:{grant.grantee}")
    return {key: tuple(sorted(value)) for key, value in sorted(paths.items())}


def describe_paths(paths: tuple[str, ...]) -> str:
    return " and ".join("a direct grant" if p == "direct" else f"role {p[5:]}" for p in paths)
