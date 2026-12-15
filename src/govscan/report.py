"""Findings reports: a JSON report for machines and an HTML report for people.

Reports are deterministic: the same inputs give byte-identical output. They never include the
wall-clock time or absolute paths, only the as-of date and file names. A report is a map of where
data is exposed, so it is Confidential (constitution principle 9): it is written outside the
repository by default and holds names and labels, never data values.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from govscan import __version__
from govscan.audit import AuditLog
from govscan.models import Platform
from govscan.rules import Finding
from govscan.triage import FailOn, FindingStatus, Status, fingerprint, gate_passes

JSON_NAME = "findings.json"
HTML_NAME = "report.html"
SCHEMA_VERSION = 1
EMPTY_NOTE = (
    "No rule fired. This means none of R1-R3 found a risk in these inputs, "
    "not that the platform is compliant."
)


DECISION_FIELDS = (
    "seq",
    "decision",
    "reason",
    "reviewer",
    "os_user",
    "recorded_at",
    "review_by",
    "scan_as_of",
)


def manifest(platform: Platform, log: AuditLog | None = None) -> dict[str, Any]:
    """Provenance for a run (principle 11): what was scanned, with which settings and tool."""
    return {
        "tool": "govscan",
        "tool_version": __version__,
        "schema_version": SCHEMA_VERSION,
        "as_of": platform.config.as_of.isoformat(),
        "config": {"dormancy_days": platform.config.dormancy_days},
        # Hashes of the bytes the loader actually parsed, not a second read of the files
        "inputs": dict(platform.input_sha256),
        # The log's state when its decisions were applied: save the head to check it later
        "audit_log": {"entries": len(log.entries), "head": log.head} if log else None,
    }


def _decision(entry: dict[str, Any] | None) -> dict[str, Any] | None:
    return {k: entry[k] for k in DECISION_FIELDS} if entry else None


def finding_record(finding: Finding, status: FindingStatus) -> dict[str, Any]:
    return {
        "id": finding.id,
        "rule": finding.rule,
        "severity": finding.severity.name,
        "subject": list(finding.subject),
        "subject_text": finding.subject_text,
        "summary": finding.summary,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "fingerprint": fingerprint(finding),
        "status": status.status.value,
        "decision": _decision(status.decision),
    }


def build_report(
    platform: Platform,
    findings: list[Finding],
    found: dict[str, FindingStatus],
    resolved: list[dict[str, Any]],
    log: AuditLog | None,
    fail_on: FailOn,
) -> dict[str, Any]:
    counts = {rule: sum(f.rule == rule for f in findings) for rule in ("R1", "R2", "R3")}
    by_status = {s.value: sum(st.status is s for st in found.values()) for s in Status}
    return {
        "manifest": manifest(platform, log),
        "summary": {
            "total": len(findings),
            "by_rule": counts,
            "by_status": by_status,
            "open": sum(st.open for st in found.values()),
            "gate": {"fail_on": fail_on.value, "passed": gate_passes(fail_on, found)},
            "note": EMPTY_NOTE if not findings else "Each finding is a proposal for human review.",
        },
        "findings": [finding_record(f, found[f.id]) for f in findings],
        # Decisions on findings that no longer fire: kept visible so a reviewer can confirm
        # the fix, not silently dropped
        "resolved": [
            {"id": e["finding_id"], "subject_text": e["subject"], "decision": _decision(e)}
            for e in resolved
        ],
    }


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def render_html(report: dict[str, Any]) -> str:
    """The HTML report. Autoescaping is always on: every value from the inputs is untrusted
    (principle 10), so names such as a column owner are rendered as text, never as markup."""
    env = Environment(
        loader=PackageLoader("govscan", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        keep_trailing_newline=True,
    )
    template = env.get_template("report.html.j2")
    return template.render(
        m=report["manifest"],
        s=report["summary"],
        findings=report["findings"],
        resolved=report["resolved"],
    )


def _write_private(path: Path, text: str) -> None:
    """Write a file readable and writable by its owner only, since reports are Confidential."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    # O_CREAT's mode applies only to new files; an existing report keeps its old mode otherwise
    os.chmod(path, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def write_reports(report: dict[str, Any], out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    paths = [out / JSON_NAME, out / HTML_NAME]
    _write_private(paths[0], render_json(report))
    _write_private(paths[1], render_html(report))
    return paths
