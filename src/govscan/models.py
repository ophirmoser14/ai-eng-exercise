"""Typed records for platform metadata, and the ordered classification and severity scales."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from enum import IntEnum, StrEnum


class Classification(IntEnum):
    """Sensitivity levels, ordered so that comparison means 'more sensitive than'."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @classmethod
    def parse(cls, text: str) -> Classification:
        """Parse an exact label such as 'RESTRICTED'. Raises ValueError for anything else."""
        try:
            return cls[text]
        except KeyError:
            allowed = ", ".join(c.name for c in cls)
            raise ValueError(f"unknown classification {text!r} (allowed: {allowed})") from None


class Severity(IntEnum):
    """Finding severity (ADR 0004)."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def step_up(self) -> Severity:
        """One level higher, capped at CRITICAL."""
        return Severity(min(self + 1, Severity.CRITICAL))


class GranteeType(StrEnum):
    PRINCIPAL = "principal"
    ROLE = "role"


@dataclass(frozen=True, order=True)
class ColumnRef:
    dataset: str
    column: str

    def __str__(self) -> str:
        return f"{self.dataset}.{self.column}"


@dataclass(frozen=True)
class CatalogueColumn:
    ref: ColumnRef
    declared: Classification
    owner: str


@dataclass(frozen=True, order=True)
class LineageEdge:
    source: ColumnRef
    target: ColumnRef


@dataclass(frozen=True)
class Principal:
    id: str
    team: str
    clearance: Classification


@dataclass(frozen=True, order=True)
class RoleMembership:
    principal_id: str
    role: str


@dataclass(frozen=True, order=True)
class Grant:
    grantee_type: GranteeType
    grantee: str
    dataset: str
    granted_date: date


@dataclass(frozen=True, order=True)
class AccessEvent:
    principal_id: str
    dataset: str
    access_date: date


@dataclass(frozen=True)
class ScanConfig:
    as_of: date
    dormancy_days: int = 90


@dataclass(frozen=True)
class Platform:
    """All validated inputs for one scan. Built only by the loader."""

    config: ScanConfig
    columns: dict[ColumnRef, CatalogueColumn]
    lineage: tuple[LineageEdge, ...]
    principals: dict[str, Principal]
    memberships: tuple[RoleMembership, ...]
    grants: tuple[Grant, ...]
    access_events: tuple[AccessEvent, ...]
    # SHA-256 of the exact bytes the loader parsed, by file name, for the run manifest
    # (provenance, not content, so two platforms with the same records still compare equal)
    input_sha256: dict[str, str] = field(default_factory=dict, compare=False)
    # Sampled values per column for R4 (ADR 0006). Data values, not metadata: they stay inside
    # the process and are left out of the printed form so they never reach a log or traceback.
    samples: dict[ColumnRef, tuple[str, ...]] = field(default_factory=dict, repr=False)
    datasets: frozenset[str] = field(init=False)
    roles: frozenset[str] = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "datasets", frozenset(r.dataset for r in self.columns))
        object.__setattr__(self, "roles", frozenset(m.role for m in self.memberships))
