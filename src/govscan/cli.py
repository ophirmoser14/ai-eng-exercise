"""Command-line entry point.

Exit codes: 0 OK; 1 the scan's gate failed (see --fail-on); 2 bad input or arguments; 3 the audit
log is missing where required, malformed or fails verification.
"""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from govscan import __version__
from govscan.audit import AuditError, AuditLog, append, require_entry, verify
from govscan.lineage import Lineage, build_lineage
from govscan.loader import InputError, load
from govscan.models import Platform
from govscan.report import R4_NOT_RUN, build_report, write_reports
from govscan.rules import Finding, run_rules
from govscan.suggester import SUGGESTERS, run_suggester
from govscan.triage import (
    DEFAULT_REVIEW_DAYS,
    Decision,
    FailOn,
    FindingStatus,
    TriageError,
    decision_record,
    latest_decisions,
    statuses,
)

DEFAULT_OUT = "out"
OK, GATE_FAILED, INPUT_ERROR, AUDIT_ERROR = 0, 1, 2, 3


def _error(message: str) -> None:
    print(f"govscan: {message}", file=sys.stderr)


def _table(findings: list[Finding], found: dict[str, FindingStatus]) -> str:
    rows = [("ID", "RULE", "SEVERITY", "STATUS", "SUBJECT")]
    rows += [
        (f.id, f.rule, f.severity.name, found[f.id].status.value, f.subject_text) for f in findings
    ]
    widths = [max(len(row[i]) for row in rows) for i in range(4)]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(row[:4], widths, strict=True))
        + "  "
        + row[4]
        for row in rows
    )


def _load_and_scan(inputs: str) -> tuple[Platform, Lineage, list[Finding]]:
    platform = load(inputs)
    lineage = build_lineage(platform)
    return platform, lineage, run_rules(platform, lineage)


def _scan(args: argparse.Namespace) -> int:
    try:
        platform, lineage, findings = _load_and_scan(args.inputs)
    except InputError as exc:
        _error(str(exc))
        return INPUT_ERROR
    print(
        f"Inputs valid: {len(platform.datasets)} datasets, {len(platform.columns)} columns, "
        f"{len(platform.lineage)} lineage edges, {len(platform.principals)} principals, "
        f"{len(platform.roles)} roles, {len(platform.grants)} grants, "
        f"{len(platform.access_events)} access events"
        + (
            f", {sum(map(len, platform.samples.values()))} sampled values in "
            f"{len(platform.samples)} columns"
            if platform.samples
            else ""
        )
        + f"; as of {platform.config.as_of}."
    )

    log: AuditLog | None = None
    if args.audit_log:
        path = Path(args.audit_log)
        if path.exists():
            try:
                log = verify(path)
                found, resolved = statuses(findings, log, platform.config.as_of)
            except AuditError as exc:
                # Never fall back to "no decisions" or trust a broken log: stop instead
                _error(f"audit log failed verification, scan stopped: {exc}")
                return AUDIT_ERROR
            print(f"Audit log intact: {len(log.entries)} entries, head hash {log.head}.")
        else:
            print(f"No audit log at {path} yet: every finding is untriaged.")
    if log is None:
        found, resolved = statuses(findings, None, platform.config.as_of)

    suggestions = None
    if args.suggest_labels:
        suggester = SUGGESTERS[args.suggest_labels]()
        suggestions = run_suggester(suggester, platform, lineage, findings)
    report = build_report(platform, findings, found, resolved, log, args.fail_on, suggestions)
    written = write_reports(report, Path(args.out))
    summary = report["summary"]
    coverage = summary["r4_coverage"]
    if not findings:
        print(summary["note"])
    else:
        counts, by_status = summary["by_rule"], summary["by_status"]
        print(
            f"{len(findings)} findings ("
            + ", ".join(f"{rule} {'not run' if n is None else n}" for rule, n in counts.items())
            + "); "
            + ", ".join(f"{n} {s}" for s, n in by_status.items() if n)
            + ". Each is a proposal for human review.\n"
        )
        print(_table(findings, found))
        if not coverage["ran"]:
            print(f"\n{R4_NOT_RUN}")
    if coverage["too_few_samples"]:
        print(
            f"\nR4 could not judge {len(coverage['too_few_samples'])} column(s) with fewer than "
            f"{coverage['min_distinct_samples']} distinct sampled values: "
            + ", ".join(coverage["too_few_samples"])
            + "."
        )
    if resolved:
        print(f"\n{len(resolved)} decision(s) cover findings that no longer fire; see the report.")
    if suggestions:
        confirmed = sum(s.confirmed_by is not None for s in suggestions.suggestions)
        print(
            f"\nLabel suggester '{suggestions.suggester}' (AI stand-in; no model called): "
            f"{len(suggestions.suggestions)} suggestion(s), {confirmed} confirmed by a finding"
            + (f", {suggestions.dropped} invalid dropped" if suggestions.dropped else "")
            + ". Suggestions are not findings: they are not triaged or gated. See the report."
        )
    print(
        "\nReport written to "
        + ", ".join(str(p) for p in written)
        + ". Reports are Confidential: do not commit or share them."
    )
    passed = summary["gate"]["passed"]
    verdict = "passed." if passed else "FAILED."
    if not passed and args.fail_on is FailOn.UNTRIAGED:
        verdict = f"FAILED: {summary['open']} finding(s) need a current decision."
    print(f"Gate (--fail-on {args.fail_on.value}): {verdict}")
    return OK if passed else GATE_FAILED


def _triage(args: argparse.Namespace) -> int:
    try:
        platform, _, findings = _load_and_scan(args.inputs)
    except InputError as exc:
        _error(str(exc))
        return INPUT_ERROR
    # Re-scan rather than read a report file, so a decision always matches the current
    # evidence and cannot be made on a report someone edited
    finding = next((f for f in findings if f.id == args.finding_id), None)
    if finding is None:
        _error(f"{args.finding_id} is not a finding in the current scan of {args.inputs}")
        return INPUT_ERROR
    try:
        record = decision_record(
            finding,
            args.decision,
            args.reason,
            args.reviewer,
            platform.config.as_of,
            args.review_by,
        )
    except TriageError as exc:
        _error(str(exc))
        return INPUT_ERROR
    try:
        entry = append(Path(args.audit_log), record)
    except AuditError as exc:
        _error(f"decision not recorded: {exc}")
        return AUDIT_ERROR
    print(
        f"Recorded entry {entry['seq']}: {entry['decision']} {finding.id} "
        f"({finding.subject_text}) by {entry['reviewer']}, valid until {entry['review_by']}.\n"
        f"Head hash is now {entry['hash']}. Keep it somewhere else and check it later with "
        "govscan audit verify --contains."
    )
    return OK


def _sha256(text: str) -> str:
    if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
        raise argparse.ArgumentTypeError(f"{text!r} is not a SHA-256 hash (64 lowercase hex)")
    return text


def _iso_date(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a date in YYYY-MM-DD form") from None


def _audit_verify(args: argparse.Namespace) -> int:
    try:
        log = verify(Path(args.log))
        latest_decisions(log)  # also checks every entry is a well-formed decision
        for expected in args.contains:
            require_entry(log, expected)
    except AuditError as exc:
        _error(f"audit log failed verification: {exc}")
        return AUDIT_ERROR
    print(f"Audit log intact: {len(log.entries)} entries, head hash {log.head}.")
    if args.contains:
        print("It still contains every entry given with --contains.")
    else:
        print(
            "Keep this head hash somewhere else and check it later with --contains, to detect "
            "entries removed from the end or a rewritten log."
        )
    return OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="govscan", description=__doc__.split("\n")[0])
    parser.add_argument("--version", action="version", version=f"govscan {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="validate inputs and scan for governance risks")
    scan.add_argument("inputs", help="directory containing the input files")
    scan.add_argument(
        "--out",
        default=DEFAULT_OUT,
        help=f"directory for the reports (default: {DEFAULT_OUT}/, which git ignores)",
    )
    scan.add_argument("--audit-log", metavar="PATH", help="apply the decisions in this log")
    scan.add_argument(
        "--fail-on",
        type=FailOn,
        choices=list(FailOn),
        default=FailOn.UNTRIAGED,
        help="exit 1 when: 'untriaged' (default) any finding lacks a current decision; "
        "'any' any finding exists; 'none' never",
    )
    scan.add_argument(
        "--suggest-labels",
        choices=sorted(SUGGESTERS),
        help="also list unconfirmed label suggestions from this suggester (off by default; "
        "'stub' is an offline keyword stand-in for a model)",
    )
    scan.set_defaults(handler=_scan)

    triage = commands.add_parser("triage", help="record a decision on a finding")
    triage.add_argument("inputs", help="directory containing the input files")
    triage.add_argument("finding_id", help="the finding's ID, for example R2-3f1bae29")
    triage.add_argument("--decision", type=Decision, choices=list(Decision), required=True)
    triage.add_argument("--reason", required=True, help="why (at least 10 characters)")
    triage.add_argument("--reviewer", required=True, help="who is deciding")
    triage.add_argument("--audit-log", metavar="PATH", required=True, help="log to append to")
    triage.add_argument(
        "--review-by",
        type=_iso_date,
        help=f"when the decision lapses (default: {DEFAULT_REVIEW_DAYS} days after the as-of "
        "date; at most a year)",
    )
    triage.set_defaults(handler=_triage)

    audit = commands.add_parser("audit", help="work with the triage audit log")
    audit_commands = audit.add_subparsers(dest="audit_command", required=True)
    audit_verify = audit_commands.add_parser("verify", help="check the log's hash chain")
    audit_verify.add_argument("log", help="path to the audit log (JSON Lines)")
    audit_verify.add_argument(
        "--contains",
        action="append",
        default=[],
        type=_sha256,
        metavar="HASH",
        help="fail unless the log still has an entry with this hash (a head hash saved earlier)",
    )
    audit_verify.set_defaults(handler=_audit_verify)

    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
