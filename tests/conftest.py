"""Shared fixtures: a small valid input directory that tests can break one file at a time."""

from __future__ import annotations

from pathlib import Path

import pytest

VALID_INPUTS = {
    "scan.yaml": "as_of: 2026-12-01\ndormancy_days: 90\n",
    "catalogue.csv": (
        "dataset,column,classification,owner\n"
        "raw_customer,tfn,RESTRICTED,customer-data\n"
        "raw_customer,name,CONFIDENTIAL,customer-data\n"
        "mart_customer,tfn_hash,INTERNAL,analytics\n"
    ),
    "lineage.csv": (
        "source_dataset,source_column,target_dataset,target_column\n"
        "raw_customer,tfn,mart_customer,tfn_hash\n"
    ),
    "principals.csv": (
        "principal_id,team,clearance\n"
        "p_alice,Data Engineering,RESTRICTED\n"
        "p_bob,Marketing,INTERNAL\n"
    ),
    "roles.csv": "principal_id,role\np_bob,marketing_analyst\n",
    "grants.csv": (
        "grantee_type,grantee,dataset,granted_date\n"
        "principal,p_alice,raw_customer,2025-01-10\n"
        "role,marketing_analyst,mart_customer,2025-03-01\n"
    ),
    "access_log.csv": (
        "principal_id,dataset,access_date\n"
        "p_alice,raw_customer,2026-11-20\n"
        "p_bob,mart_customer,2026-10-02\n"
    ),
}


@pytest.fixture
def inputs(tmp_path: Path) -> Path:
    for name, content in VALID_INPUTS.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    return tmp_path


def append(directory: Path, name: str, line: str) -> None:
    with (directory / name).open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
