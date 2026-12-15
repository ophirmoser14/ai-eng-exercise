"""Read and validate scan inputs. Any problem stops the run with every error listed.

Inputs are untrusted (constitution principle 10): CSVs are parsed as plain data, YAML only with
``yaml.safe_load``, identifiers are restricted to a safe character set, and nothing is evaluated.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
from collections.abc import Callable, Iterator
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml

from govscan.models import (
    AccessEvent,
    CatalogueColumn,
    Classification,
    ColumnRef,
    Grant,
    GranteeType,
    LineageEdge,
    Platform,
    Principal,
    RoleMembership,
    ScanConfig,
)

HEADERS: dict[str, tuple[str, ...]] = {
    "catalogue.csv": ("dataset", "column", "classification", "owner"),
    "lineage.csv": ("source_dataset", "source_column", "target_dataset", "target_column"),
    "principals.csv": ("principal_id", "team", "clearance"),
    "roles.csv": ("principal_id", "role"),
    "grants.csv": ("grantee_type", "grantee", "dataset", "granted_date"),
    "access_log.csv": ("principal_id", "dataset", "access_date"),
    "samples.csv": ("dataset", "column", "value"),
}
# Inputs that may be absent; every other file in HEADERS is required
OPTIONAL = {"samples.csv"}
# Sampling stays minimal (principle 8, ADR 0006)
MAX_SAMPLES_PER_COLUMN = 100
MAX_SAMPLE_LENGTH = 1000
CONFIG_FILE = "scan.yaml"
CONFIG_KEYS = {"as_of", "dormancy_days"}

_IDENTIFIER = re.compile(r"^[A-Za-z0-9_-]+$")
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class InputError(Exception):
    """Inputs failed validation. ``errors`` lists every problem found."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__(f"{len(errors)} input error(s):\n" + "\n".join(f"  - {e}" for e in errors))


class _Errors:
    def __init__(self) -> None:
        self.items: list[str] = []
        # SHA-256 of the exact bytes parsed, per file, so the run manifest describes what was
        # scanned rather than whatever is on disk when the report is written (principle 11)
        self.hashes: dict[str, str] = {}

    def read(self, path: Path) -> bytes:
        data = path.read_bytes()
        self.hashes[path.name] = hashlib.sha256(data).hexdigest()
        return data

    def add(self, where: str, message: str) -> None:
        self.items.append(f"{where}: {message}")


def _identifier(value: str, field: str) -> str:
    if not _IDENTIFIER.match(value):
        raise ValueError(f"{field} {value!r} must be non-empty and use only A-Z, a-z, 0-9, _ or -")
    return value


def _text(value: str, field: str) -> str:
    if not value or value != value.strip():
        raise ValueError(f"{field} {value!r} must be non-empty with no leading/trailing spaces")
    return value


def _date(value: str, field: str) -> date:
    if not _ISO_DATE.match(value):
        raise ValueError(f"{field} {value!r} must be a date in YYYY-MM-DD form")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValueError(f"{field} {value!r} is not a valid date") from None


def _label(value: str, field: str) -> Classification:
    try:
        return Classification.parse(value)
    except ValueError as exc:
        raise ValueError(f"{field}: {exc}") from None


def _rows(directory: Path, name: str, errors: _Errors) -> Iterator[tuple[str, dict[str, str]]]:
    """Yield (location, row) for each data row, after checking the file and its header."""
    path = directory / name
    if not path.is_file():
        if name not in OPTIONAL:
            errors.add(name, "file not found")
        return
    try:
        # utf-8-sig drops the byte-order mark that Excel adds when saving CSV files
        text = errors.read(path).decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        errors.add(name, f"not valid UTF-8: {exc}")
        return
    with io.StringIO(text, newline="") as handle:
        reader = csv.reader(handle, strict=True)
        try:
            header = next(reader, None)
            if header is None or tuple(header) != HEADERS[name]:
                errors.add(name, f"header must be {','.join(HEADERS[name])}; got {header}")
                return
            for row in reader:
                where = f"{name} line {reader.line_num}"
                if len(row) != len(header):
                    errors.add(where, f"expected {len(header)} fields, got {len(row)}")
                    continue
                yield where, dict(zip(header, row, strict=True))
        except csv.Error as exc:
            errors.add(f"{name} line {reader.line_num}", f"malformed CSV: {exc}")


def _parse_rows(
    directory: Path, name: str, parse: Callable[[dict[str, str]], Any], errors: _Errors
) -> list[tuple[str, Any]]:
    parsed = []
    for where, row in _rows(directory, name, errors):
        try:
            parsed.append((where, parse(row)))
        except ValueError as exc:
            errors.add(where, str(exc))
    return parsed


def _load_config(directory: Path, errors: _Errors) -> ScanConfig | None:
    path = directory / CONFIG_FILE
    if not path.is_file():
        errors.add(CONFIG_FILE, "file not found")
        return None
    try:
        raw = yaml.safe_load(errors.read(path).decode("utf-8"))
    except (yaml.YAMLError, ValueError) as exc:
        # PyYAML raises ValueError for impossible dates such as 2026-13-01
        errors.add(CONFIG_FILE, f"invalid YAML: {exc}")
        return None
    if not isinstance(raw, dict):
        errors.add(CONFIG_FILE, "must be a mapping of settings")
        return None
    unknown = sorted(str(k) for k in raw if k not in CONFIG_KEYS)
    if unknown:
        errors.add(CONFIG_FILE, f"unknown setting(s): {', '.join(unknown)}")
    as_of = raw.get("as_of")
    if isinstance(as_of, str):
        try:
            as_of = _date(as_of, "as_of")
        except ValueError as exc:
            errors.add(CONFIG_FILE, str(exc))
            return None
    if not isinstance(as_of, date) or isinstance(as_of, datetime):
        errors.add(CONFIG_FILE, "as_of is required and must be a date in YYYY-MM-DD form")
        return None
    dormancy = raw.get("dormancy_days", 90)
    if isinstance(dormancy, bool) or not isinstance(dormancy, int) or dormancy < 1:
        errors.add(CONFIG_FILE, f"dormancy_days must be a positive whole number; got {dormancy!r}")
        return None
    return ScanConfig(as_of=as_of, dormancy_days=dormancy)


def load(directory: str | Path) -> Platform:
    """Load and validate every input in ``directory``. Raises InputError listing all problems."""
    directory = Path(directory)
    errors = _Errors()
    config = _load_config(directory, errors)

    def column(row: dict[str, str]) -> CatalogueColumn:
        ref = ColumnRef(
            _identifier(row["dataset"], "dataset"), _identifier(row["column"], "column")
        )
        return CatalogueColumn(
            ref, _label(row["classification"], "classification"), _text(row["owner"], "owner")
        )

    def edge(row: dict[str, str]) -> LineageEdge:
        return LineageEdge(
            ColumnRef(
                _identifier(row["source_dataset"], "source_dataset"),
                _identifier(row["source_column"], "source_column"),
            ),
            ColumnRef(
                _identifier(row["target_dataset"], "target_dataset"),
                _identifier(row["target_column"], "target_column"),
            ),
        )

    def principal(row: dict[str, str]) -> Principal:
        return Principal(
            _identifier(row["principal_id"], "principal_id"),
            _text(row["team"], "team"),
            _label(row["clearance"], "clearance"),
        )

    def membership(row: dict[str, str]) -> RoleMembership:
        return RoleMembership(
            _identifier(row["principal_id"], "principal_id"), _identifier(row["role"], "role")
        )

    def grant(row: dict[str, str]) -> Grant:
        try:
            grantee_type = GranteeType(row["grantee_type"])
        except ValueError:
            raise ValueError(
                f"grantee_type {row['grantee_type']!r} must be 'principal' or 'role'"
            ) from None
        return Grant(
            grantee_type,
            _identifier(row["grantee"], "grantee"),
            _identifier(row["dataset"], "dataset"),
            _date(row["granted_date"], "granted_date"),
        )

    def access(row: dict[str, str]) -> AccessEvent:
        return AccessEvent(
            _identifier(row["principal_id"], "principal_id"),
            _identifier(row["dataset"], "dataset"),
            _date(row["access_date"], "access_date"),
        )

    def sample(row: dict[str, str]) -> tuple[ColumnRef, str]:
        ref = ColumnRef(
            _identifier(row["dataset"], "dataset"), _identifier(row["column"], "column")
        )
        if len(row["value"]) > MAX_SAMPLE_LENGTH:
            # The value itself is never echoed into an error message
            raise ValueError(f"value for {ref} is longer than {MAX_SAMPLE_LENGTH} characters")
        return ref, row["value"]

    columns: dict[ColumnRef, CatalogueColumn] = {}
    for where, col in _parse_rows(directory, "catalogue.csv", column, errors):
        if col.ref in columns:
            errors.add(where, f"duplicate column {col.ref}")
        columns[col.ref] = col
    datasets = {ref.dataset for ref in columns}

    lineage: list[LineageEdge] = []
    seen_edges: set[LineageEdge] = set()
    for where, e in _parse_rows(directory, "lineage.csv", edge, errors):
        for end, ref in (("source", e.source), ("target", e.target)):
            if ref not in columns:
                errors.add(where, f"{end} column {ref} is not in catalogue.csv")
        if e.source == e.target:
            errors.add(where, f"column {e.source} cannot be its own source")
        if e in seen_edges:
            errors.add(where, f"duplicate lineage edge {e.source} -> {e.target}")
        else:
            seen_edges.add(e)
            lineage.append(e)

    principals: dict[str, Principal] = {}
    for where, p in _parse_rows(directory, "principals.csv", principal, errors):
        if p.id in principals:
            errors.add(where, f"duplicate principal {p.id}")
        principals[p.id] = p

    memberships: list[RoleMembership] = []
    for where, m in _parse_rows(directory, "roles.csv", membership, errors):
        if m.principal_id not in principals:
            errors.add(where, f"principal {m.principal_id} is not in principals.csv")
        if m in memberships:
            errors.add(where, f"duplicate membership of {m.principal_id} in {m.role}")
        else:
            memberships.append(m)
    roles = {m.role for m in memberships}

    grants: list[Grant] = []
    seen_grants: set[tuple[GranteeType, str, str]] = set()
    for where, g in _parse_rows(directory, "grants.csv", grant, errors):
        known = principals if g.grantee_type is GranteeType.PRINCIPAL else roles
        source = "principals.csv" if g.grantee_type is GranteeType.PRINCIPAL else "roles.csv"
        if g.grantee not in known:
            errors.add(where, f"{g.grantee_type} {g.grantee} is not in {source}")
        if g.dataset not in datasets:
            errors.add(where, f"dataset {g.dataset} is not in catalogue.csv")
        key = (g.grantee_type, g.grantee, g.dataset)
        if key in seen_grants:
            errors.add(where, f"duplicate grant of {g.dataset} to {g.grantee_type} {g.grantee}")
        else:
            seen_grants.add(key)
            grants.append(g)

    events: list[AccessEvent] = []
    for where, a in _parse_rows(directory, "access_log.csv", access, errors):
        if a.principal_id not in principals:
            errors.add(where, f"principal {a.principal_id} is not in principals.csv")
        if a.dataset not in datasets:
            errors.add(where, f"dataset {a.dataset} is not in catalogue.csv")
        events.append(a)

    samples: dict[ColumnRef, list[str]] = {}
    for where, (ref, value) in _parse_rows(directory, "samples.csv", sample, errors):
        if ref not in columns:
            errors.add(where, f"column {ref} is not in catalogue.csv")
        values = samples.setdefault(ref, [])
        values.append(value)
        if len(values) == MAX_SAMPLES_PER_COLUMN + 1:
            errors.add(where, f"more than {MAX_SAMPLES_PER_COLUMN} sampled values for {ref}")

    if not columns and not any(e.startswith("catalogue.csv") for e in errors.items):
        errors.add("catalogue.csv", "contains no columns")

    if errors.items or config is None:
        raise InputError(errors.items)

    return Platform(
        config=config,
        columns=dict(sorted(columns.items())),
        lineage=tuple(sorted(lineage)),
        principals=dict(sorted(principals.items())),
        memberships=tuple(sorted(memberships)),
        grants=tuple(sorted(grants)),
        access_events=tuple(sorted(events)),
        input_sha256=dict(sorted(errors.hashes.items())),
        samples={ref: tuple(values) for ref, values in sorted(samples.items())},
    )
