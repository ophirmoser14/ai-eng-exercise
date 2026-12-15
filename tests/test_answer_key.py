"""The rules measured against the answer key (constitution principle 13).

The key is exhaustive: every expected finding must be produced with its severity and evidence,
no known-clean case may fire, and any finding not in the key is a false positive.
"""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import date

import pytest

from govscan.lineage import build_lineage
from govscan.loader import load
from govscan.rules import Finding, run_rules
from tests.answer_key import SAMPLE_DIR, load_answer_key

RULES = ("R1", "R2", "R3", "R4")


@pytest.fixture(scope="module")
def findings() -> list[Finding]:
    platform = load(SAMPLE_DIR)
    return run_rules(platform, build_lineage(platform))


@pytest.fixture(scope="module")
def key():
    return load_answer_key()


def score(findings: list[Finding], key) -> dict[str, dict[str, object]]:
    """Recall and false positives per rule, as the plan's verification section asks."""
    _, expected, _ = key
    produced = {(f.rule, f.subject) for f in findings}
    wanted = {(e.rule, e.subject) for e in expected}
    result = {}
    for rule in RULES:
        mine = {s for s in produced if s[0] == rule}
        theirs = {s for s in wanted if s[0] == rule}
        result[rule] = {
            "recall": f"{len(mine & theirs)}/{len(theirs)}",
            "false_positives": sorted(s[1] for s in mine - theirs),
            "missed": sorted(s[1] for s in theirs - mine),
        }
    return result


def test_every_planted_issue_is_found_and_nothing_else(findings, key):
    result = score(findings, key)
    for rule, outcome in result.items():
        assert not outcome["missed"], (rule, result)
        assert not outcome["false_positives"], (rule, result)


def test_no_known_clean_case_fires(findings, key):
    _, _, clean = key
    produced = {(f.rule, f.subject) for f in findings}
    fired = [c for c in clean if (c.rule, c.subject) in produced]
    assert not fired


def _by_subject(findings):
    return {(f.rule, f.subject): f for f in findings}


def test_severity_matches_the_key(findings, key):
    _, expected, _ = key
    produced = _by_subject(findings)
    # Missing findings are reported by the recall test; here only produced ones are compared.
    wrong = [
        (e.rule, e.subject, e.severity, produced[(e.rule, e.subject)].severity.name)
        for e in expected
        if (e.rule, e.subject) in produced
        and produced[(e.rule, e.subject)].severity.name != e.severity
    ]
    assert not wrong


def _normalise(value):
    return value.isoformat() if isinstance(value, date) else value


def test_evidence_matches_the_key(findings, key):
    _, expected, _ = key
    produced = _by_subject(findings)
    wrong = []
    for e in expected:
        if (e.rule, e.subject) not in produced:
            continue  # reported by the recall test
        evidence = produced[(e.rule, e.subject)].evidence
        for field, value in e.details.items():
            if evidence.get(field) != _normalise(value):
                wrong.append((e.rule, e.subject, field, value, evidence.get(field)))
    assert not wrong


def test_leak_caused_r2_findings_link_to_their_r1_findings(findings):
    r1_ids = {f.id for f in findings if f.rule == "R1"}
    for f in findings:
        if f.rule == "R2" and f.evidence["caused_by_leakage"]:
            assert f.evidence["related_findings"], f
            assert set(f.evidence["related_findings"]) <= r1_ids, f


def test_a_second_run_gives_identical_findings_in_the_same_order(findings):
    platform = load(SAMPLE_DIR)
    again = run_rules(platform, build_lineage(platform))
    assert again == findings
    assert [f.id for f in again] == [f.id for f in findings]


def test_finding_ids_are_unique(findings):
    ids = [f.id for f in findings]
    assert len(set(ids)) == len(ids)


DUMP_FINDINGS = (
    "from govscan.loader import load; from govscan.lineage import build_lineage; "
    "from govscan.rules import run_rules; import sys; p = load(sys.argv[1]); "
    "[print(f.id, f.severity.name, f.summary, f.evidence, f.remediation) "
    "for f in run_rules(p, build_lineage(p))]"
)


def _findings_in_new_process(hash_seed: int) -> bytes:
    env = {**os.environ, "PYTHONHASHSEED": str(hash_seed)}
    command = [sys.executable, "-c", DUMP_FINDINGS, str(SAMPLE_DIR)]
    # Fixed command (this interpreter, a constant script, the sample directory): no external input.
    return subprocess.run(command, env=env, capture_output=True, check=True).stdout  # noqa: S603


def test_separate_processes_with_different_hash_seeds_give_identical_findings():
    # String hashing, and so set ordering, changes between processes; findings must not. Eight
    # seeds make it very unlikely that an ordering bug agrees across all of them by chance.
    outputs = {_findings_in_new_process(seed) for seed in range(8)}
    assert len(outputs) == 1
