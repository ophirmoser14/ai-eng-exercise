"""Label suggester (ADR 0003, ADR 0007): suggestions for human review, never findings.

A suggester sees column names and labels only, never sampled values. Its output is untrusted
(principle 10): every suggestion is validated before use, and anything malformed is dropped and
counted. The shipped suggester is a keyword stub. No model is called in this repository; a model
adapter would implement ``LabelSuggester`` behind its own decision record.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from govscan.lineage import Lineage
from govscan.models import Classification, ColumnRef, Platform
from govscan.rules import Finding

MAX_REASON = 200
# A response longer than this many items per column asked about is treated as malformed
MAX_ITEMS_PER_COLUMN = 10
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class ColumnInfo:
    """What a suggester may see about a column: names and the current label, no values."""

    dataset: str
    column: str
    label: str


class LabelSuggester(Protocol):
    name: str

    def suggest(self, columns: Sequence[ColumnInfo], allowed: Sequence[str]) -> list[Any]:
        """Raw suggestions, each expected to be a mapping with column ("dataset.column"),
        label and reason. Returned as Any: the caller validates every field."""
        ...


class KeywordStub:
    """Deterministic, offline stand-in for a model: whole words in the column name."""

    name = "stub"
    # Ordered most sensitive first; each pattern is a run of whole words in the name
    RULES: tuple[tuple[tuple[str, ...], str], ...] = (
        (("tfn",), "RESTRICTED"),
        (("card",), "RESTRICTED"),
        (("account", "number"), "RESTRICTED"),
        (("full", "name"), "CONFIDENTIAL"),
        (("dob",), "CONFIDENTIAL"),
        (("email",), "CONFIDENTIAL"),
        (("phone",), "CONFIDENTIAL"),
        (("address",), "CONFIDENTIAL"),
    )

    def suggest(self, columns: Sequence[ColumnInfo], allowed: Sequence[str]) -> list[Any]:
        out = []
        for info in columns:
            words = tuple(info.column.lower().split("_"))
            for pattern, label in self.RULES:
                n = len(pattern)
                if any(words[i : i + n] == pattern for i in range(len(words) - n + 1)):
                    out.append(
                        {
                            "column": f"{info.dataset}.{info.column}",
                            "label": label,
                            "reason": f"column name contains '{'_'.join(pattern)}'",
                        }
                    )
                    break
        return out


SUGGESTERS: dict[str, Callable[[], LabelSuggester]] = {"stub": KeywordStub}


@dataclass(frozen=True)
class Suggestion:
    column: str
    current: str
    suggested: str
    reason: str
    confirmed_by: str | None  # ID of an R4 finding on the same column, if any


@dataclass(frozen=True)
class SuggestionResult:
    suggester: str
    suggestions: list[Suggestion]
    dropped: int  # raw suggestions that failed validation

    def as_dict(self) -> dict[str, Any]:
        return {
            "suggester": self.suggester,
            "note": (
                "Suggester output, unconfirmed unless confirmed_by names a finding. "
                "Not findings: not triaged and not gated."
            ),
            "dropped_invalid": self.dropped,
            "items": [vars(s) for s in self.suggestions],
        }


def _valid_reason(reason: Any) -> bool:
    return isinstance(reason, str) and 0 < len(reason) <= MAX_REASON and not _CONTROL.search(reason)


def run_suggester(
    suggester: LabelSuggester, platform: Platform, lineage: Lineage, findings: list[Finding]
) -> SuggestionResult:
    columns = [
        ColumnInfo(ref.dataset, ref.column, lineage.effective[ref].name)
        for ref in sorted(platform.columns)
    ]
    asked = {f"{c.dataset}.{c.column}": ColumnRef(c.dataset, c.column) for c in columns}
    allowed = [c.name for c in Classification]
    r4_by_column = {f.subject[0]: f.id for f in findings if f.rule == "R4"}

    try:
        raw = suggester.suggest(columns, allowed)
    except Exception:  # an add-on's failure must not stop the scan or be trusted
        raw = None
    if not isinstance(raw, list) or len(raw) > MAX_ITEMS_PER_COLUMN * len(columns):
        # A failed, malformed or runaway response is reported as one dropped result
        return SuggestionResult(suggester.name, [], 1)

    valid: dict[str, list[tuple[str, str]]] = {}
    dropped = 0
    for item in raw:
        if not isinstance(item, dict):
            dropped += 1
            continue
        column, label, reason = item.get("column"), item.get("label"), item.get("reason")
        if (
            not isinstance(column, str)
            or column not in asked
            or not isinstance(label, str)
            or label not in allowed
            or not _valid_reason(reason)
        ):
            dropped += 1
            continue
        valid.setdefault(column, []).append((label, reason))

    kept = []
    for column, items in sorted(valid.items()):
        if len({label for label, _ in items}) > 1:
            # Conflicting labels are ambiguous, and keeping whichever came first would make the
            # result depend on the suggester's output order (principle 4): drop them all
            dropped += len(items)
            continue
        dropped += len(items) - 1  # repeats of the same label add nothing
        label, reason = min(items)  # same label: pick the reason independently of order
        effective = lineage.effective[asked[column]]
        if Classification[label] <= effective:
            continue  # agrees with or is below the current label: nothing to review
        kept.append(Suggestion(column, effective.name, label, reason, r4_by_column.get(column)))
    return SuggestionResult(suggester.name, kept, dropped)
