"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys

from govscan import __version__
from govscan.lineage import build_lineage
from govscan.loader import InputError, load
from govscan.rules import Finding, run_rules

EMPTY_NOTE = (
    "No rule fired. This means none of R1-R3 found a risk in these inputs, "
    "not that the platform is compliant."
)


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
        return 2
    print(
        f"Inputs valid: {len(platform.datasets)} datasets, {len(platform.columns)} columns, "
        f"{len(platform.lineage)} lineage edges, {len(platform.principals)} principals, "
        f"{len(platform.roles)} roles, {len(platform.grants)} grants, "
        f"{len(platform.access_events)} access events; as of {platform.config.as_of}."
    )
    findings = run_rules(platform, lineage)
    if not findings:
        print(EMPTY_NOTE)
        return 0
    counts = {rule: sum(f.rule == rule for f in findings) for rule in ("R1", "R2", "R3")}
    print(
        f"{len(findings)} findings (R1 {counts['R1']}, R2 {counts['R2']}, R3 {counts['R3']}). "
        "Each is a proposal for human review.\n"
    )
    print(_table(findings))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="govscan", description=__doc__)
    parser.add_argument("--version", action="version", version=f"govscan {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="validate inputs and scan for governance risks")
    scan.add_argument("inputs", help="directory containing the input files")
    scan.set_defaults(handler=_scan)
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
