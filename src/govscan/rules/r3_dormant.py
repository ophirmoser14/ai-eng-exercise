"""R3 Dormant privileged access: access to sensitive data unused within the dormancy window."""

from __future__ import annotations

from datetime import date, timedelta

from govscan.lineage import Lineage
from govscan.models import Classification, Platform, Severity
from govscan.rules.base import Finding, access_paths, describe_paths

SEVERITY = {Classification.CONFIDENTIAL: Severity.LOW, Classification.RESTRICTED: Severity.MEDIUM}


def r3_dormant_access(platform: Platform, lineage: Lineage) -> list[Finding]:
    as_of = platform.config.as_of
    window_start = as_of - timedelta(days=platform.config.dormancy_days)

    last_use: dict[tuple[str, str], date] = {}
    for event in platform.access_events:
        if event.access_date > as_of:
            continue  # events after the as-of date are ignored
        key = (event.principal_id, event.dataset)
        last_use[key] = max(last_use.get(key, event.access_date), event.access_date)

    findings = []
    for (principal_id, dataset), paths in access_paths(platform).items():
        effective = lineage.dataset_effective(dataset)
        if effective not in SEVERITY:
            continue
        last = last_use.get((principal_id, dataset))
        if last is not None and last >= window_start:
            continue
        used = f"last used {last.isoformat()}" if last else "never used"
        findings.append(
            Finding(
                rule="R3",
                subject=(principal_id, dataset),
                severity=SEVERITY[effective],
                summary=(
                    f"{principal_id} has access to {dataset} ({effective.name}) but has "
                    f"{used} as of {as_of.isoformat()}."
                ),
                evidence={
                    "principal": principal_id,
                    "dataset": dataset,
                    "effective": effective.name,
                    "access_paths": list(paths),
                    "last_access": last.isoformat() if last else None,
                    "window_start": window_start.isoformat(),
                    "as_of": as_of.isoformat(),
                },
                remediation=f"Revoke access via {describe_paths(paths)} unless it is still needed.",
            )
        )
    return findings
