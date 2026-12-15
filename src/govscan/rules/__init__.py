"""Governance rules R1-R4 and the shared Finding type.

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
from govscan.rules.r4_sensitive_content import r4_coverage, r4_sensitive_content

__all__ = ["RULE_NAMES", "Finding", "r4_coverage", "run_rules"]

RULE_NAMES = {
    "R1": "classification leakage",
    "R2": "over-privileged access",
    "R3": "dormant privileged access",
    "R4": "sensitive content under a lower label",
}


def run_rules(platform: Platform, lineage: Lineage) -> list[Finding]:
    """All findings, most severe first, then by rule and subject."""
    r1 = r1_classification_leakage(platform, lineage)
    findings = [
        *r1,
        *r2_over_privileged_access(platform, lineage, r1),
        *r3_dormant_access(platform, lineage),
        *r4_sensitive_content(platform, lineage),
    ]
    return sorted(findings, key=lambda f: (-f.severity, f.rule, f.subject))
