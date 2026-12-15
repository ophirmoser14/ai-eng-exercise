"""R2 Over-privileged access: a principal can read a dataset above their clearance."""

from __future__ import annotations

from govscan.lineage import Lineage
from govscan.models import Classification, Platform
from govscan.rules.base import Finding, access_paths, base_severity, describe_paths


def r2_over_privileged_access(
    platform: Platform, lineage: Lineage, r1_findings: list[Finding]
) -> list[Finding]:
    findings = []
    for (principal_id, dataset), paths in access_paths(platform).items():
        clearance = platform.principals[principal_id].clearance
        declared = lineage.dataset_declared(dataset)
        effective = lineage.dataset_effective(dataset)
        if clearance >= effective:
            continue
        # The exposure exists only because of leakage when the declared label alone is within
        # the principal's clearance.
        caused_by_leakage = clearance >= declared
        severity = base_severity(effective)
        if caused_by_leakage:
            severity = severity.step_up()
        # Link the R1 findings for this dataset's columns that put it above this clearance.
        related = sorted(
            f.id
            for f in r1_findings
            if f.evidence["column"].split(".")[0] == dataset
            and Classification[f.evidence["effective"]] > clearance
        )
        cause = (
            "only because of classification leakage"
            if caused_by_leakage
            else f"declared {declared.name}"
        )
        findings.append(
            Finding(
                rule="R2",
                subject=(principal_id, dataset),
                severity=severity,
                summary=(
                    f"{principal_id} (cleared {clearance.name}) can read {dataset}, which is "
                    f"effectively {effective.name} ({cause})."
                ),
                evidence={
                    "principal": principal_id,
                    "clearance": clearance.name,
                    "dataset": dataset,
                    "declared": declared.name,
                    "effective": effective.name,
                    "access_paths": list(paths),
                    "caused_by_leakage": caused_by_leakage,
                    "related_findings": related,
                },
                remediation=(
                    f"Fix the leak in {', '.join(related)} first; until then, review or remove "
                    f"access via {describe_paths(paths)}."
                    if caused_by_leakage
                    else f"Remove access via {describe_paths(paths)}, or review the clearance."
                ),
            )
        )
    return findings
