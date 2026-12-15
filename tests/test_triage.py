"""Triage, statuses and the gate, end to end through the CLI on the small fixture platform.

The fixture has two findings: R1 on mart_customer.tfn_hash (labelled INTERNAL, derived from a
RESTRICTED column) and R2 for p_bob (INTERNAL clearance) reading mart_customer via a role.
"""

import json
from datetime import date
from pathlib import Path

import pytest

from govscan.audit import _entry_hash, verify
from govscan.cli import main
from govscan.lineage import build_lineage
from govscan.loader import load
from govscan.models import Severity
from govscan.rules import run_rules
from govscan.triage import Decision, TriageError, decision_record, fingerprint
from tests.conftest import append

REASON = "Reviewed with the data owner; documented in the risk register."


def _ids(inputs: Path) -> dict[str, str]:
    platform = load(inputs)
    return {f.rule: f.id for f in run_rules(platform, build_lineage(platform))}


def _triage(inputs, log, finding_id, decision="dismiss", *extra) -> int:
    argv = ["triage", str(inputs), finding_id, "--decision", decision, "--reason", REASON]
    return main([*argv, "--reviewer", "Test Reviewer", "--audit-log", str(log), *extra])


def _scan(inputs, log, *extra) -> tuple[int, dict]:
    out = inputs / "out"
    code = main(["scan", str(inputs), "--out", str(out), "--audit-log", str(log), *extra])
    report = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    return code, report


def _status(report: dict, finding_id: str) -> str:
    return next(f["status"] for f in report["findings"] if f["id"] == finding_id)


@pytest.fixture
def log(inputs) -> Path:
    return inputs.parent / f"{inputs.name}-audit.jsonl"


def test_untriaged_findings_fail_the_default_gate_with_exit_1(inputs, log):
    code, report = _scan(inputs, log)
    assert code == 1
    assert report["summary"]["by_status"]["untriaged"] == 2
    assert report["summary"]["gate"] == {"fail_on": "untriaged", "passed": False}
    assert report["manifest"]["audit_log"] is None


def test_gate_passes_once_every_finding_has_a_current_decision(inputs, log, capsys):
    ids = _ids(inputs)
    assert _triage(inputs, log, ids["R1"], "accept") == 0
    assert _scan(inputs, log)[0] == 1
    assert _triage(inputs, log, ids["R2"], "dismiss") == 0
    code, report = _scan(inputs, log)
    assert code == 0
    assert _status(report, ids["R1"]) == "accepted"
    assert _status(report, ids["R2"]) == "dismissed"
    assert report["manifest"]["audit_log"] == {"entries": 2, "head": verify(log).head}
    assert "Gate (--fail-on untriaged): passed." in capsys.readouterr().out


def test_fail_on_any_fails_even_when_all_triaged_and_none_never_fails(inputs, log):
    for finding_id in _ids(inputs).values():
        _triage(inputs, log, finding_id)
    assert _scan(inputs, log, "--fail-on", "any")[0] == 1
    assert _scan(inputs, log, "--fail-on", "none")[0] == 0


def test_changed_evidence_reopens_a_decision_as_needs_review(inputs, log):
    r2 = _ids(inputs)["R2"]
    _triage(inputs, log, r2)
    # A new direct grant gives p_bob a second access path: same finding ID, new evidence
    append(inputs, "grants.csv", "principal,p_bob,mart_customer,2026-06-01")
    assert _ids(inputs)["R2"] == r2
    code, report = _scan(inputs, log)
    assert _status(report, r2) == "needs review"
    assert code == 1


def test_decision_lapses_after_its_review_by_date_against_the_as_of_date(inputs, log):
    r1 = _ids(inputs)["R1"]
    _triage(inputs, log, r1, "accept", "--review-by", "2027-01-31")
    (inputs / "scan.yaml").write_text("as_of: 2027-01-31\ndormancy_days: 90\n", encoding="utf-8")
    assert _status(_scan(inputs, log)[1], r1) == "accepted"  # valid through the review-by date
    (inputs / "scan.yaml").write_text("as_of: 2027-02-01\ndormancy_days: 90\n", encoding="utf-8")
    assert _status(_scan(inputs, log)[1], r1) == "expired"


def test_dormant_access_decision_survives_a_later_as_of_date(inputs, log):
    # p_alice gets access to mart_customer and never uses it: an R3 finding whose evidence
    # includes the as-of date and window start, which move on every later scan
    append(inputs, "grants.csv", "principal,p_alice,mart_customer,2025-06-01")
    r3 = _ids(inputs)["R3"]
    _triage(inputs, log, r3, "accept")
    (inputs / "scan.yaml").write_text("as_of: 2026-12-02\ndormancy_days: 90\n", encoding="utf-8")
    assert _ids(inputs)["R3"] == r3
    assert _status(_scan(inputs, log)[1], r3) == "accepted"
    # Its own evidence changing still reopens it: a second path through the role
    append(inputs, "roles.csv", "p_alice,marketing_analyst")
    assert _status(_scan(inputs, log)[1], r3) == "needs review"


def test_latest_decision_wins_and_earlier_ones_stay_in_the_log(inputs, log):
    r1 = _ids(inputs)["R1"]
    _triage(inputs, log, r1, "dismiss")
    _triage(inputs, log, r1, "accept")
    report = _scan(inputs, log)[1]
    assert _status(report, r1) == "accepted"
    assert len(verify(log).entries) == 2


def test_fixed_finding_moves_to_resolved_and_does_not_affect_the_gate(inputs, log):
    ids = _ids(inputs)
    _triage(inputs, log, ids["R1"], "accept")
    _triage(inputs, log, ids["R2"], "accept")
    # Relabel the column: R1 stops firing; R2 remains but its evidence changes
    catalogue = (inputs / "catalogue.csv").read_text(encoding="utf-8")
    (inputs / "catalogue.csv").write_text(
        catalogue.replace("tfn_hash,INTERNAL", "tfn_hash,RESTRICTED"), encoding="utf-8"
    )
    code, report = _scan(inputs, log)
    assert [r["id"] for r in report["resolved"]] == [ids["R1"]]
    assert [f["id"] for f in report["findings"]] == [ids["R2"]]
    assert _status(report, ids["R2"]) == "needs review"
    assert code == 1


def test_broken_log_stops_the_scan_with_exit_3_and_writes_no_report(inputs, log, capsys):
    _triage(inputs, log, _ids(inputs)["R1"])
    entry = json.loads(log.read_text(encoding="utf-8"))
    entry["decision"] = "accept"
    log.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    out = inputs / "out"
    assert main(["scan", str(inputs), "--out", str(out), "--audit-log", str(log)]) == 3
    assert not (out / "findings.json").exists()
    assert "scan stopped" in capsys.readouterr().err


def test_well_chained_but_malformed_entry_is_rejected(inputs, log):
    # Someone with write access forges an entry and recomputes its hash: the chain is intact,
    # but an unknown decision must never be silently treated as a dismissal
    _triage(inputs, log, _ids(inputs)["R1"])
    entry = json.loads(log.read_text(encoding="utf-8"))
    entry["decision"] = "ignore-forever"
    entry["hash"] = _entry_hash(entry)
    log.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    out = inputs / "out"
    assert main(["scan", str(inputs), "--out", str(out), "--audit-log", str(log)]) == 3
    assert main(["audit", "verify", str(log)]) == 3


def test_missing_log_means_no_decisions_yet(inputs, log, capsys):
    code, report = _scan(inputs, log)
    assert code == 1
    assert "every finding is untriaged" in capsys.readouterr().out


def test_triage_refuses_an_id_not_in_the_current_scan_and_writes_nothing(inputs, log, capsys):
    assert _triage(inputs, log, "R1-00000000") == 2
    assert "not a finding in the current scan" in capsys.readouterr().err
    assert not log.exists()


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (["--review-by", "2026-12-01"], "must be after the scan's as-of date"),
        (["--review-by", "2027-12-02"], "more than 365 days"),
    ],
)
def test_triage_enforces_review_by_bounds(inputs, log, capsys, extra, message):
    assert _triage(inputs, log, _ids(inputs)["R1"], "accept", *extra) == 2
    assert message in capsys.readouterr().err
    assert not log.exists()


def test_review_by_defaults_to_90_days_and_may_be_exactly_a_year(inputs, log):
    r1 = _ids(inputs)["R1"]
    _triage(inputs, log, r1)
    _triage(inputs, log, r1, "dismiss", "--review-by", "2027-12-01")
    entries = verify(log).entries
    assert [e["review_by"] for e in entries] == ["2027-03-01", "2027-12-01"]


def test_triage_requires_a_real_reason_and_reviewer(inputs, log, capsys):
    r1 = _ids(inputs)["R1"]
    base = ["triage", str(inputs), r1, "--decision", "dismiss", "--audit-log", str(log)]
    assert main([*base, "--reason", "ok      ", "--reviewer", "A"]) == 2
    assert main([*base, "--reason", REASON, "--reviewer", "   "]) == 2
    with pytest.raises(SystemExit):
        main([*base, "--reviewer", "A"])  # no reason at all
    assert not log.exists()


def test_entry_records_who_when_why_and_the_evidence_fingerprint(inputs, log):
    r2 = _ids(inputs)["R2"]
    _triage(inputs, log, r2, "accept")
    entry = verify(log).entries[0]
    report = _scan(inputs, log)[1]
    finding = next(f for f in report["findings"] if f["id"] == r2)
    assert entry["fingerprint"] == finding["fingerprint"]
    assert entry["reviewer"] == "Test Reviewer"
    assert entry["os_user"]
    assert entry["recorded_at"]
    assert entry["reason"] == REASON
    assert finding["decision"]["seq"] == 1


def test_fingerprint_ignores_wording_but_not_evidence(inputs):
    platform = load(inputs)
    finding = run_rules(platform, build_lineage(platform))[0]
    reworded = type(finding)(
        **{**finding.__dict__, "summary": "other words", "remediation": "other words"}
    )
    assert fingerprint(reworded) == fingerprint(finding)
    # A severity change (for example a new severity table) must reopen the decision
    other = Severity.LOW if finding.severity is not Severity.LOW else Severity.HIGH
    rescored = type(finding)(**{**finding.__dict__, "severity": other})
    assert fingerprint(rescored) != fingerprint(finding)
    changed = type(finding)(**{**finding.__dict__, "evidence": {**finding.evidence, "x": "y"}})
    assert fingerprint(changed) != fingerprint(finding)


def test_decision_record_rejects_overlong_text(inputs):
    platform = load(inputs)
    finding = run_rules(platform, build_lineage(platform))[0]
    with pytest.raises(TriageError, match="at most"):
        decision_record(finding, Decision.DISMISS, "x" * 1001, "A", date(2026, 12, 1))


def test_html_shows_status_and_escapes_the_reviewers_reason(inputs, log):
    r1 = _ids(inputs)["R1"]
    argv = ["triage", str(inputs), r1, "--decision", "accept", "--audit-log", str(log)]
    main([*argv, "--reviewer", "<b>Eve</b>", "--reason", "<script>alert('reason')</script>"])
    _scan(inputs, log)
    html = (inputs / "out" / "report.html").read_text(encoding="utf-8")
    assert "&lt;script&gt;alert(&#39;reason&#39;)&lt;/script&gt;" in html
    assert "&lt;b&gt;Eve&lt;/b&gt;" in html
    assert "<script" not in html
    assert ">accepted<" in html
    assert verify(log).head in html
