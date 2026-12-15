"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys

from govscan import __version__
from govscan.loader import InputError, load


def _scan(args: argparse.Namespace) -> int:
    try:
        platform = load(args.inputs)
    except InputError as exc:
        print(f"govscan: {exc}", file=sys.stderr)
        return 2
    print(
        f"Inputs valid: {len(platform.datasets)} datasets, {len(platform.columns)} columns, "
        f"{len(platform.lineage)} lineage edges, {len(platform.principals)} principals, "
        f"{len(platform.roles)} roles, {len(platform.grants)} grants, "
        f"{len(platform.access_events)} access events; as of {platform.config.as_of}."
    )
    print("Rules are not implemented yet; no findings produced.")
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
