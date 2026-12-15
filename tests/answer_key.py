"""Read the sample answer key into simple records. Used by the sample-data and rule tests."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import yaml

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "data" / "sample"
ANSWER_KEY = SAMPLE_DIR / "expected_findings.yaml"

SUBJECT_FIELDS = {
    "R1": ("column",),
    "R4": ("column",),
    "R2": ("principal", "dataset"),
    "R3": ("principal", "dataset"),
}
EXTRA_FIELDS = {
    "R1": {"effective", "lineage_path"},
    "R2": {"access_paths", "caused_by_leakage"},
    "R3": {"access_paths", "last_access"},
    "R4": {"implied", "detections"},
}


@dataclass(frozen=True)
class Expected:
    rule: str
    subject: tuple[str, ...]
    severity: str
    details: dict[str, Any]


@dataclass(frozen=True)
class Clean:
    rule: str
    subject: tuple[str, ...]


def _subject(entry: dict[str, Any]) -> tuple[str, ...]:
    fields = SUBJECT_FIELDS[entry["rule"]]
    if set(entry["subject"]) != set(fields):
        raise ValueError(f"{entry['rule']} subject must have {fields}; got {entry['subject']}")
    return tuple(entry["subject"][f] for f in fields)


def load_answer_key(path: Path = ANSWER_KEY) -> tuple[date, list[Expected], list[Clean]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    expected = []
    for entry in raw["expected_findings"]:
        extra = set(entry) - {"rule", "subject", "severity", "why"}
        if extra != EXTRA_FIELDS[entry["rule"]]:
            raise ValueError(f"{entry['rule']} {entry['subject']} has fields {sorted(extra)}")
        details = {k: entry[k] for k in extra}
        expected.append(Expected(entry["rule"], _subject(entry), entry["severity"], details))
    clean = [Clean(c["rule"], _subject(c)) for c in raw["known_clean"]]
    return raw["as_of"], expected, clean
