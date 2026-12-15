"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from govscan import __version__
from govscan.audit import AuditError, require_entry, verify
from govscan.lineage import build_lineage
from govscan.loader import InputError, load
from govscan.report import EMPTY_NOTE, build_report, write_reports
from govscan.rules import Finding, run_rules

DEFAULT_OUT = "out"

# Exit codes
OK, INPUT_ERROR, AUDIT_ERROR = 0, 2, 3


def _table(findings: list[Finding]) -> str:
    rows = [("ID", "RULE", "SEVERITY", "SUBJECT")]
    rows += [(f.id, f.rule, f.severity.name, f.subject_text) for f in findings]
    widths = [max(len(row[i]) for row in rows) for i in range(3)]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(row[:3], widths, strict=True))
        + "  "
        + row[3]
        for row in rows
    )


def _scan(args: argparse.Namespace) -> int:
    try:
        platform = load(args.inputs)
        lineage = build_lineage(platform)
    except InputError as exc:
        print(f"govscan: {exc}", file=sys.stderr)
        return INPUT_ERROR
    print(
        f"Inputs valid: {len(platform.datasets)} datasets, {len(platform.columns)} columns, "
        f"{len(platform.lineage)} lineage edges, {len(platform.principals)} principals, "
        f"{len(platform.roles)} roles, {len(platform.grants)} grants, "
        f"{len(platform.access_events)} access events; as of {platform.config.as_of}."
    )
    findings = run_rules(platform, lineage)
    report = build_report(platform, findings)
    written = write_reports(report, Path(args.out))
    if not findings:
        print(EMPTY_NOTE)
    else:
        counts = report["summary"]["by_rule"]
        print(
            f"{len(findings)} findings (R1 {counts['R1']}, R2 {counts['R2']}, R3 {counts['R3']}). "
            "Each is a proposal for human review.\n"
        )
        print(_table(findings))
    print(
        "\nReport written to "
        + ", ".join(str(p) for p in written)
        + ". Reports are Confidential: do not commit or share them."
    )
    return OK


def _sha256(text: str) -> str:
    if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
        raise argparse.ArgumentTypeError(f"{text!r} is not a SHA-256 hash (64 lowercase hex)")
    return text


def _audit_verify(args: argparse.Namespace) -> int:
    try:
        log = verify(Path(args.log))
        for expected in args.contains:
            require_entry(log, expected)
    except AuditError as exc:
        print(f"govscan: audit log failed verification: {exc}", file=sys.stderr)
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
    parser = argparse.ArgumentParser(prog="govscan", description=__doc__)
    parser.add_argument("--version", action="version", version=f"govscan {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="validate inputs and scan for governance risks")
    scan.add_argument("inputs", help="directory containing the input files")
    scan.add_argument(
        "--out",
        default=DEFAULT_OUT,
        help=f"directory for the reports (default: {DEFAULT_OUT}/, which git ignores)",
    )
    scan.set_defaults(handler=_scan)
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
