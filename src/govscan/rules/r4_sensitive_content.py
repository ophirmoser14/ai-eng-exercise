"""R4 Sensitive content under a lower label: sampled values hold data above the column's
effective classification (ADR 0006). Evidence gives counts, never values."""

from __future__ import annotations

from typing import Any

from govscan.detectors import MIN_SAMPLES, detect, distinct_values
from govscan.lineage import Lineage
from govscan.models import Platform
from govscan.rules.base import Finding, base_severity


def r4_coverage(platform: Platform) -> dict[str, Any]:
    """What R4 could judge, so a quiet R4 is never mistaken for a clean one (principle 5).

    R4 runs only when samples.csv is supplied. A column with fewer than MIN_SAMPLES distinct
    values is not judged, and is listed so a reviewer can see the gap.
    """
    ran = bool(platform.samples) or "samples.csv" in platform.input_sha256
    thin = [
        str(column)
        for column, values in sorted(platform.samples.items())
        if len(distinct_values(values)) < MIN_SAMPLES
    ]
    return {
        "ran": ran,
        "columns_judged": len(platform.samples) - len(thin),
        "too_few_samples": thin,
        "min_distinct_samples": MIN_SAMPLES,
    }


def r4_sensitive_content(platform: Platform, lineage: Lineage) -> list[Finding]:
    findings = []
    for column, values in sorted(platform.samples.items()):
        effective = lineage.effective[column]
        above = [d for d in detect(values) if d.detector.implies > effective]
        if not above:
            continue
        implied = max(d.detector.implies for d in above)
        severity = base_severity(implied)
        if implied - effective >= 2:
            severity = severity.step_up()
        names = " and ".join(d.detector.label for d in above)
        owner = platform.columns[column].owner
        findings.append(
            Finding(
                rule="R4",
                subject=(str(column),),
                severity=severity,
                summary=(
                    f"{column} is effectively {effective.name}, but its sampled values hold "
                    f"{names}, which are {implied.name}."
                ),
                evidence={
                    "column": str(column),
                    "owner": owner,
                    "declared": lineage.declared[column].name,
                    "effective": effective.name,
                    "implied": implied.name,
                    "detections": [d.describe() for d in above],
                },
                remediation=(
                    f"Ask the owner ({owner}) to check the column. If it holds real {names}, "
                    f"relabel it {implied.name} or remove them at the source, then "
                    f"rescan so lineage carries the new label downstream. If the matches are "
                    f"not real identifiers, dismiss with that reason."
                ),
            )
        )
    return findings
