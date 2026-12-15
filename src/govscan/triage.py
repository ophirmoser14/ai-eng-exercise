"""Triage: human decisions on findings, and the status each finding has in a scan (ADR 0005).

A decision counts only while it still matches what the reviewer saw and has not passed its
review-by date. Each decision records a fingerprint of the finding's severity and evidence; if the
evidence changes (a new access path, a higher severity), the old decision no longer covers it and
the finding needs review again. Expiry is checked against the scan's as-of date, never the wall
clock, so the same inputs and log always give the same statuses.
"""

from __future__ import annotations

import getpass
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from typing import Any

from govscan.audit import AuditError, AuditLog
from govscan.rules import Finding

DEFAULT_REVIEW_DAYS = 90
MAX_REVIEW_DAYS = 365
MAX_TEXT = 1000
MIN_REASON = 10
ENTRY_TYPE = "triage"


class Decision(StrEnum):
    ACCEPT = "accept"  # a real risk, acknowledged by its owner until the review-by date
    DISMISS = "dismiss"  # not a risk (false positive, or mitigated outside what govscan sees)


class Status(StrEnum):
    UNTRIAGED = "untriaged"
    ACCEPTED = "accepted"
    DISMISSED = "dismissed"
    NEEDS_REVIEW = "needs review"  # evidence changed since the decision
    EXPIRED = "expired"  # the scan's as-of date is past the decision's review-by date


OPEN = frozenset({Status.UNTRIAGED, Status.NEEDS_REVIEW, Status.EXPIRED})


class TriageError(Exception):
    """A decision could not be recorded as given."""


# Evidence fields that describe the scan rather than the finding (R3's as-of date and the start
# of its dormancy window). They change on every run with a later as-of date, so including them
# would reopen every R3 decision the next day.
RUN_CONTEXT = frozenset({"as_of", "window_start"})


def fingerprint(finding: Finding) -> str:
    """Hash of what the reviewer saw: rule, subject, severity and evidence (not the wording).

    Run-context fields are left out, so a decision lapses only when the finding's own evidence
    changes or its review-by date passes, not because the scan was run on a later date.
    """
    body = {
        "rule": finding.rule,
        "subject": list(finding.subject),
        "severity": finding.severity.name,
        "evidence": {k: v for k, v in finding.evidence.items() if k not in RUN_CONTEXT},
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _os_user() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return "unknown"


def _text(value: str, name: str, minimum: int = 1) -> str:
    value = " ".join(value.split())
    if len(value) < minimum:
        raise TriageError(f"{name} must be at least {minimum} characters")
    if len(value) > MAX_TEXT:
        raise TriageError(f"{name} must be at most {MAX_TEXT} characters")
    return value


def decision_record(
    finding: Finding,
    decision: Decision,
    reason: str,
    reviewer: str,
    as_of: date,
    review_by: date | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """The audit-log record for one decision. Raises TriageError if it is not acceptable."""
    if review_by is None:
        review_by = as_of + timedelta(days=DEFAULT_REVIEW_DAYS)
    if review_by <= as_of:
        raise TriageError(f"review-by date {review_by} must be after the scan's as-of date {as_of}")
    if review_by > as_of + timedelta(days=MAX_REVIEW_DAYS):
        raise TriageError(
            f"review-by date {review_by} is more than {MAX_REVIEW_DAYS} days after the scan's "
            f"as-of date {as_of}; decisions must be revisited at least yearly"
        )
    now = now or datetime.now(UTC)
    return {
        "type": ENTRY_TYPE,
        "finding_id": finding.id,
        "subject": finding.subject_text,
        "fingerprint": fingerprint(finding),
        "decision": decision.value,
        "reason": _text(reason, "reason", MIN_REASON),
        "reviewer": _text(reviewer, "reviewer"),
        # Self-asserted, like the reviewer name: govscan has no authentication (README)
        "os_user": _os_user(),
        "recorded_at": now.replace(microsecond=0).isoformat(),
        "scan_as_of": as_of.isoformat(),
        "review_by": review_by.isoformat(),
    }


@dataclass(frozen=True)
class FindingStatus:
    status: Status
    decision: dict[str, Any] | None  # the latest decision for this finding, if any

    @property
    def open(self) -> bool:
        return self.status in OPEN


_REQUIRED = {
    "finding_id": str,
    "subject": str,
    "fingerprint": str,
    "decision": str,
    "reason": str,
    "reviewer": str,
    "os_user": str,
    "recorded_at": str,
    "scan_as_of": str,
    "review_by": str,
}


def _checked(entry: dict[str, Any]) -> dict[str, Any]:
    """A chain can be intact and an entry still malformed; never act on one silently."""
    where = f"audit log entry {entry['seq']}"
    if entry.get("type") != ENTRY_TYPE:
        raise AuditError(f"{where}: unknown entry type {entry.get('type')!r}")
    for name, kind in _REQUIRED.items():
        if not isinstance(entry.get(name), kind):
            raise AuditError(f"{where}: {name} is missing or not text")
    if entry["decision"] not in set(Decision):
        raise AuditError(f"{where}: unknown decision {entry['decision']!r}")
    try:
        date.fromisoformat(entry["review_by"])
    except ValueError:
        raise AuditError(f"{where}: review_by is not a date") from None
    return entry


def latest_decisions(log: AuditLog) -> dict[str, dict[str, Any]]:
    """The most recent decision per finding ID; earlier ones stay in the log as history."""
    latest: dict[str, dict[str, Any]] = {}
    for entry in log.entries:
        latest[_checked(entry)["finding_id"]] = entry
    return latest


def statuses(
    findings: list[Finding], log: AuditLog | None, as_of: date
) -> tuple[dict[str, FindingStatus], list[dict[str, Any]]]:
    """Each finding's status, and the decisions for findings that no longer fire (resolved)."""
    latest = latest_decisions(log) if log else {}
    result: dict[str, FindingStatus] = {}
    for finding in findings:
        entry = latest.get(finding.id)
        if entry is None:
            status = Status.UNTRIAGED
        elif entry["fingerprint"] != fingerprint(finding):
            status = Status.NEEDS_REVIEW
        elif as_of > date.fromisoformat(entry["review_by"]):
            status = Status.EXPIRED
        elif entry["decision"] == Decision.ACCEPT:
            status = Status.ACCEPTED
        else:
            status = Status.DISMISSED
        result[finding.id] = FindingStatus(status, entry)
    current = {f.id for f in findings}
    resolved = [entry for fid, entry in sorted(latest.items()) if fid not in current]
    return result, resolved


class FailOn(StrEnum):
    """When a scan should exit non-zero, so a pipeline can gate on it (ADR 0005)."""

    NONE = "none"  # never: report only
    ANY = "any"  # any finding, triaged or not
    UNTRIAGED = "untriaged"  # any finding without a current decision (the default)


def gate_passes(fail_on: FailOn, found: dict[str, FindingStatus]) -> bool:
    if fail_on is FailOn.NONE:
        return True
    if fail_on is FailOn.ANY:
        return not found
    return not any(s.open for s in found.values())
