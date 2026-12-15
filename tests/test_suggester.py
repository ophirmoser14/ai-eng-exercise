"""Label suggester (ADR 0007): scored against the answer key, untrusted output validated, values
never shown to it, and suggestions kept apart from findings and the gate."""

from __future__ import annotations

import json

import pytest
import yaml

from govscan import cli
from govscan.cli import main
from govscan.lineage import build_lineage
from govscan.loader import load
from govscan.rules import run_rules
from govscan.suggester import MAX_ITEMS_PER_COLUMN, MAX_REASON, KeywordStub, run_suggester
from tests.answer_key import ANSWER_KEY, SAMPLE_DIR


@pytest.fixture(scope="module")
def sample():
    platform = load(SAMPLE_DIR)
    lineage = build_lineage(platform)
    return platform, lineage, run_rules(platform, lineage)


def suggest_with(suggester, sample):
    platform, lineage, findings = sample
    return run_suggester(suggester, platform, lineage, findings)


# --- Scored against the answer key --------------------------------------------------------------


def test_stub_is_scored_against_the_answer_key(sample):
    key = yaml.safe_load(ANSWER_KEY.read_text(encoding="utf-8"))["label_suggestions"]
    should = {e["column"]: e["label"] for e in key["should_suggest"]}
    must_not = {e["column"] for e in key["must_not_suggest"]}
    made = {s.column: s.suggested for s in suggest_with(KeywordStub(), sample).suggestions}

    hits = {c for c in made if c in should and made[c] == should[c]}
    false_positives = set(made) - set(should)
    misses = set(should) - hits
    # The stub reads names only, so it misses the notes column that R4 catches from values.
    # A better suggester should change these numbers; this test then shows by how much.
    assert hits == {"raw_payments.card_ref", "raw_support_tickets.caller_email"}
    assert misses == {"raw_support_tickets.notes"}
    assert not false_positives
    assert not set(made) & must_not


def test_suggestion_confirmed_only_by_a_matching_r4_finding(sample):
    _, _, findings = sample
    r4 = {f.subject[0]: f.id for f in findings if f.rule == "R4"}
    by_column = {s.column: s for s in suggest_with(KeywordStub(), sample).suggestions}
    assert by_column["raw_payments.card_ref"].confirmed_by == r4["raw_payments.card_ref"]
    assert by_column["raw_support_tickets.caller_email"].confirmed_by is None


# --- Untrusted output ---------------------------------------------------------------------------


class Fake:
    name = "fake"

    def __init__(self, output=None, error=None):
        self.output, self.error, self.seen = output, error, None

    def suggest(self, columns, allowed):
        self.seen = (list(columns), list(allowed))
        if self.error:
            raise self.error
        return self.output


VALID = {"column": "raw_support_tickets.caller_email", "label": "CONFIDENTIAL", "reason": "email"}


def test_malformed_suggestions_are_dropped_and_counted(sample):
    output = [
        VALID,
        {**VALID},  # duplicate for the same column
        {**VALID, "column": "raw_support_tickets.unknown"},  # not a column it was asked about
        {**VALID, "column": "raw_payments.card_ref", "label": "TOP_SECRET"},
        {**VALID, "column": "raw_payments.card_ref", "label": "restricted"},  # exact labels only
        {**VALID, "column": "raw_payments.card_ref", "label": 3},
        {**VALID, "column": "raw_payments.card_ref", "reason": "x" * (MAX_REASON + 1)},
        {**VALID, "column": "raw_payments.card_ref", "reason": "line\nbreak"},
        {**VALID, "column": "raw_payments.card_ref", "reason": ""},
        {"column": "raw_payments.card_ref", "label": "RESTRICTED"},  # no reason
        "raw_payments.card_ref is RESTRICTED",  # not a mapping
    ]
    result = suggest_with(Fake(output), sample)
    assert [s.column for s in result.suggestions] == ["raw_support_tickets.caller_email"]
    assert result.dropped == len(output) - 1


@pytest.mark.parametrize("fake", [Fake("not a list"), Fake(None), Fake(error=RuntimeError("x"))])
def test_a_failed_or_malformed_response_yields_nothing_and_is_counted(fake, sample):
    result = suggest_with(fake, sample)
    assert result.suggestions == [] and result.dropped == 1


def test_conflicting_labels_for_a_column_are_all_dropped(sample):
    card = {"column": "raw_payments.card_ref", "reason": "card"}
    output = [VALID, {**card, "label": "RESTRICTED"}, {**card, "label": "INTERNAL"}]
    for order in (output, output[::-1]):
        result = suggest_with(Fake(order), sample)
        assert [s.column for s in result.suggestions] == ["raw_support_tickets.caller_email"]
        assert result.dropped == 2


def test_repeats_keep_one_suggestion_whatever_the_order(sample):
    output = [{**VALID, "reason": "second"}, {**VALID, "reason": "first"}]
    for order in (output, output[::-1]):
        result = suggest_with(Fake(order), sample)
        assert [s.reason for s in result.suggestions] == ["first"]
        assert result.dropped == 1


def test_a_runaway_response_is_treated_as_malformed(sample):
    platform, _, _ = sample
    limit = MAX_ITEMS_PER_COLUMN * len(platform.columns)
    assert len(suggest_with(Fake([VALID] * limit), sample).suggestions) == 1
    result = suggest_with(Fake([VALID] * (limit + 1)), sample)
    assert result.suggestions == [] and result.dropped == 1


def test_suggestions_at_or_below_the_effective_label_are_not_shown(sample):
    output = [
        {"column": "clean_customer.tfn", "label": "RESTRICTED", "reason": "already right"},
        {"column": "raw_customer.full_name", "label": "INTERNAL", "reason": "lower"},
        # declared INTERNAL but effectively RESTRICTED through lineage
        {"column": "mart_marketing_audience.customer_key", "label": "CONFIDENTIAL", "reason": "r"},
    ]
    result = suggest_with(Fake(output), sample)
    assert result.suggestions == [] and result.dropped == 0


def test_suggester_sees_names_and_labels_but_never_sampled_values(sample):
    platform, _, _ = sample
    fake = Fake([])
    suggest_with(fake, sample)
    columns, allowed = fake.seen
    assert allowed == ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
    assert len(columns) == len(platform.columns)
    # The label shown is the effective one, so a suggester never argues with a label that
    # lineage has already raised (declared INTERNAL, effectively RESTRICTED)
    shown_labels = {f"{c.dataset}.{c.column}": c.label for c in columns}
    assert shown_labels["mart_marketing_audience.customer_key"] == "RESTRICTED"
    shown = repr(columns)
    for values in platform.samples.values():
        for value in values:
            assert value not in shown


# --- Kept apart from findings and the gate ------------------------------------------------------


def run(tmp_path, capsys, *extra):
    out = tmp_path / "out"
    code = main(["scan", str(SAMPLE_DIR), "--out", str(out), *extra])
    report = json.loads((out / "findings.json").read_text())
    return code, report, (out / "report.html").read_text(), capsys.readouterr().out


def test_off_by_default(tmp_path, capsys):
    _, report, html, printed = run(tmp_path, capsys)
    assert report["suggestions"] is None
    assert report["manifest"]["label_suggester"] is None
    assert "Unconfirmed label suggestions" not in html
    assert "Label suggester" not in printed


def test_suggestions_change_neither_findings_nor_the_gate(tmp_path, capsys):
    code_off, off, _, _ = run(tmp_path / "a", capsys)
    code_on, on, html, printed = run(tmp_path / "b", capsys, "--suggest-labels", "stub")
    assert code_on == code_off
    assert on["findings"] == off["findings"]
    assert on["summary"] == off["summary"]
    assert on["manifest"]["label_suggester"] == "stub"
    assert len(on["suggestions"]["items"]) == 2
    assert "no model was called" in html
    assert "AI-generated" not in html  # the stub is not AI and must not be called so
    assert "no model called" in printed


def test_suggester_reason_is_escaped_in_the_html(tmp_path, capsys, monkeypatch):
    hostile = {
        "column": "raw_support_tickets.caller_email",
        "label": "CONFIDENTIAL",
        "reason": "<script>alert(1)</script>",
    }
    monkeypatch.setitem(cli.SUGGESTERS, "stub", lambda: Fake([hostile]))
    _, _, html, _ = run(tmp_path, capsys, "--suggest-labels", "stub")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
