"""R1 Classification leakage: a column's effective classification is above its declared label."""

from __future__ import annotations

from govscan.lineage import Lineage
from govscan.models import Platform
from govscan.rules.base import Finding, base_severity


def r1_classification_leakage(platform: Platform, lineage: Lineage) -> list[Finding]:
    findings = []
    for column in sorted(lineage.effective):
        declared, effective = lineage.declared[column], lineage.effective[column]
        if effective <= declared:
            continue
        severity = base_severity(effective)
        if effective - declared >= 2:
            severity = severity.step_up()
        path = lineage.origin_path(column)
        findings.append(
            Finding(
                rule="R1",
                subject=(str(column),),
                severity=severity,
                summary=(
                    f"{column} is labelled {declared.name} but is derived from {path[0]}, "
                    f"which is {effective.name}."
                ),
                evidence={
                    "column": str(column),
                    "owner": platform.columns[column].owner,
                    "declared": declared.name,
                    "effective": effective.name,
                    "lineage_path": [str(c) for c in path],
                },
                remediation=(
                    f"Ask the owner ({platform.columns[column].owner}) to relabel {column} as "
                    f"{effective.name}, or, if a transformation removes the sensitive content "
                    f"(masking, aggregation), dismiss with that reason."
                ),
            )
        )
    return findings
