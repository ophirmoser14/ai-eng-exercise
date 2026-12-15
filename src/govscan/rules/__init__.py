"""Governance rules R1-R3 and the shared Finding type.

Each rule reads the validated platform and its lineage, and returns findings. ``run_rules`` runs
them all and returns the findings in a fixed order, so the same inputs always give the same output.
"""

from __future__ import annotations

from govscan.lineage import Lineage
from govscan.models import Platform
from govscan.rules.base import Finding
from govscan.rules.r1_leakage import r1_classification_leakage
from govscan.rules.r2_over_privilege import r2_over_privileged_access
from govscan.rules.r3_dormant import r3_dormant_access

__all__ = ["Finding", "run_rules"]


def run_rules(platform: Platform, lineage: Lineage) -> list[Finding]:
    """All findings, most severe first, then by rule and subject."""
    r1 = r1_classification_leakage(platform, lineage)
    findings = [
        *r1,
        *r2_over_privileged_access(platform, lineage, r1),
        *r3_dormant_access(platform, lineage),
    ]
    return sorted(findings, key=lambda f: (-f.severity, f.rule, f.subject))
