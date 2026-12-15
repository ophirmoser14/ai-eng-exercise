"""Deterministic detectors for sensitive values (ADR 0006): a pattern plus a checksum.

They read sampled values and return only counts. No value, or part of one, leaves this module.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from govscan.models import Classification

# Runs of digits, allowing a single space or hyphen between digits ("416 410 544", "933-186-753")
_DIGIT_RUN = re.compile(r"(?<!\d)\d(?:[ -]?\d)+(?!\d)")
_TFN_WEIGHTS = (1, 4, 3, 7, 5, 8, 6, 9, 10)

MIN_SAMPLES = 3
# The longest number any detector checks (a 19-digit card)
MAX_DIGITS = 19


def tfn_valid(digits: str) -> bool:
    """An Australian tax file number: 9 digits whose weighted sum is divisible by 11."""
    if len(digits) != 9:
        return False
    return sum(int(d) * w for d, w in zip(digits, _TFN_WEIGHTS, strict=True)) % 11 == 0


def luhn_valid(digits: str) -> bool:
    """A payment card number: 13 to 19 digits passing the Luhn check."""
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


@dataclass(frozen=True)
class Detector:
    name: str
    label: str
    implies: Classification
    check: Callable[[str], bool]

    def matches(self, value: str) -> bool:
        return any(self._valid(c) for c in _candidates(value))

    def _valid(self, digits: str) -> bool:
        # A repeated digit ("000000000") is a placeholder, not an identifier
        return len(set(digits)) > 1 and self.check(digits)


def _candidates(value: str) -> set[str]:
    """Digit strings to check: every run of consecutive groups within each run of digits.

    A separator can join two numbers as easily as split one ("ref 12 116295044"), so checking
    only whole runs would miss the TFN there.
    """
    found = set()
    for run in _DIGIT_RUN.findall(value):
        groups = re.split(r"[ -]", run)
        for start in range(len(groups)):
            for end in range(start + 1, len(groups) + 1):
                digits = "".join(groups[start:end])
                if len(digits) > MAX_DIGITS:
                    break
                found.add(digits)
    return found


DETECTORS = (
    Detector("tfn", "tax file numbers", Classification.RESTRICTED, tfn_valid),
    Detector("card", "payment card numbers", Classification.RESTRICTED, luhn_valid),
)


@dataclass(frozen=True)
class Detection:
    detector: Detector
    matched: int
    sampled: int

    def describe(self) -> str:
        return f"{self.detector.name}: {self.matched} of {self.sampled} distinct sampled values"


def distinct_values(values: Iterable[str]) -> list[str]:
    """Non-empty values, each counted once. A value repeated in every sampled row (dummy data,
    a pasted example) is one piece of evidence, not several."""
    return sorted({v.strip() for v in values if v.strip()})


def detect(values: Iterable[str]) -> list[Detection]:
    """Detectors matching a column: at least MIN_SAMPLES distinct non-empty values, and half or
    more of them matching."""
    present = distinct_values(values)
    if len(present) < MIN_SAMPLES:
        return []
    found = []
    for detector in DETECTORS:
        matched = sum(detector.matches(v) for v in present)
        if matched * 2 >= len(present):
            found.append(Detection(detector, matched, len(present)))
    return found
