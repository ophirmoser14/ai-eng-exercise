"""R4 sensitive content under a lower label (ADR 0006): detectors, the samples input, the rule,
and the guarantee that sampled values never leave the process."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from govscan.cli import main
from govscan.detectors import DETECTORS, detect, luhn_valid, tfn_valid
from govscan.lineage import build_lineage
from govscan.loader import MAX_SAMPLE_LENGTH, MAX_SAMPLES_PER_COLUMN, load
from govscan.models import ColumnRef, Severity
from govscan.report import empty_note
from govscan.rules import r4_coverage, run_rules
from tests.answer_key import SAMPLE_DIR
from tests.conftest import append
from tests.test_loader import errors_for
from tests.test_rules import CONF, INT, REST, make

# Synthetic: generated checksum-valid TFNs, and published test card numbers
TFN = "116295044"
TFNS = (TFN, "816500803", "593655326", "126897982")
CARD = "4111111111111111"
CARDS = (CARD, "5555555555554444", "4012888888881881")
TFN_DETECTOR, CARD_DETECTOR = DETECTORS


# --- Detectors ----------------------------------------------------------------------------------


def test_tfn_check_digit():
    assert tfn_valid(TFN)
    assert not tfn_valid("116295045")  # last digit changed
    assert not tfn_valid("11629504")  # 8 digits
    assert not tfn_valid("1162950440")  # 10 digits


def test_luhn_check_and_length():
    assert luhn_valid(CARD)
    assert luhn_valid("378282246310005")  # 15 digits
    assert not luhn_valid("4111111111111112")
    assert not luhn_valid("424242424242")  # Luhn-valid but only 12 digits


@pytest.mark.parametrize(
    "value",
    [
        TFN,
        "116 295 044",
        "116-295-044",
        f"TFN {TFN} given on call",
        "id:116295044.",
        f"ref 12 {TFN}",  # a separator joins it to another number
        f"{TFN}-7",
    ],
)
def test_tfn_is_found_with_separators_and_inside_text(value):
    assert TFN_DETECTOR.matches(value)
    assert not CARD_DETECTOR.matches(value)


@pytest.mark.parametrize(
    "value",
    [
        "1162950441",  # the TFN is part of a longer number
        "116  295 044",  # two spaces is not a separator
        "000000000",  # placeholder
        "0000000000000000",  # placeholder that passes Luhn
        "",
    ],
)
def test_lookalikes_and_placeholders_do_not_match(value):
    assert not any(d.matches(value) for d in DETECTORS)


def test_threshold_needs_three_distinct_values_and_at_least_half_matching():
    a, b, c, _ = TFNS
    assert detect([a, b]) == []  # too few values
    assert detect([a, b, "", "  "]) == []  # blanks do not count towards the minimum
    half = detect([a, b, "x", "y"])
    assert [(d.matched, d.sampled) for d in half] == [(2, 4)]
    assert detect([a, "x", "y", "z"]) == []  # one in four is below half
    assert [d.matched for d in detect([a, b, c])] == [3]


def test_a_repeated_value_counts_once():
    # The same dummy TFN pasted into every row is one piece of evidence, not three
    assert detect([TFN, TFN, TFN]) == []
    assert detect([TFN, f" {TFN} ", TFN, "x"]) == []
    # Repeats of a non-matching value cannot dilute a match below half either
    assert [(d.matched, d.sampled) for d in detect([*TFNS[:2], "x", "x", "x"])] == [(2, 3)]


# --- The samples input --------------------------------------------------------------------------


def test_samples_file_is_optional(inputs):
    assert load(inputs).samples == {}


def test_samples_load_and_are_hashed_for_the_manifest(inputs):
    append(inputs, "samples.csv", "dataset,column,value")
    append(inputs, "samples.csv", f"mart_customer,tfn_hash,{TFN}")
    platform = load(inputs)
    assert platform.samples == {ColumnRef("mart_customer", "tfn_hash"): (TFN,)}
    assert "samples.csv" in platform.input_sha256


def test_sample_for_unknown_column_is_rejected(inputs):
    append(inputs, "samples.csv", "dataset,column,value")
    append(inputs, "samples.csv", "mart_customer,nope,x")
    assert any("mart_customer.nope is not in catalogue.csv" in e for e in errors_for(inputs))


def test_sampling_limits_are_enforced_without_echoing_the_value(inputs):
    append(inputs, "samples.csv", "dataset,column,value")
    for _ in range(MAX_SAMPLES_PER_COLUMN + 1):
        append(inputs, "samples.csv", "mart_customer,tfn_hash,x")
    secret = "9" * (MAX_SAMPLE_LENGTH + 1)
    append(inputs, "samples.csv", f"raw_customer,tfn,{secret}")
    errors = errors_for(inputs)
    assert sum("more than 100 sampled values" in e for e in errors) == 1
    assert any("longer than 1000 characters" in e for e in errors)
    assert not any(secret in e for e in errors)


def test_platform_printed_form_holds_no_sampled_values(inputs):
    append(inputs, "samples.csv", "dataset,column,value")
    append(inputs, "samples.csv", f"mart_customer,tfn_hash,{TFN}")
    assert TFN not in repr(load(inputs))


# --- The rule -----------------------------------------------------------------------------------


def r4(platform):
    return [f for f in run_rules(platform, build_lineage(platform)) if f.rule == "R4"]


def with_samples(platform, samples):
    return replace(platform, samples={ColumnRef(*c.split(".")): v for c, v in samples.items()})


def test_fires_on_effective_level_and_steps_up_on_a_gap_of_two():
    platform = with_samples(make({"t.notes": INT, "t.cards": CONF}), {
        "t.notes": TFNS[:3],
        "t.cards": CARDS,
    })  # fmt: skip
    found = {f.subject[0]: f for f in r4(platform)}
    assert found["t.notes"].severity is Severity.CRITICAL
    assert found["t.cards"].severity is Severity.HIGH
    assert found["t.cards"].evidence["detections"] == ["card: 3 of 3 distinct sampled values"]


def test_does_not_fire_where_lineage_already_raised_the_level():
    platform = make({"a.tfn": REST, "b.key": INT}, edges=[("a.tfn", "b.key")])
    assert r4(with_samples(platform, {"b.key": TFNS[:3]})) == []


def test_both_detectors_are_listed_when_both_match():
    mixed = tuple(f"{t} {c}" for t, c in zip(TFNS, CARDS, strict=False))
    platform = with_samples(make({"t.mixed": INT}), {"t.mixed": mixed})
    (finding,) = r4(platform)
    assert finding.evidence["detections"] == [
        "tfn: 3 of 3 distinct sampled values",
        "card: 3 of 3 distinct sampled values",
    ]


# --- Values never leave the process -------------------------------------------------------------


def test_reports_and_output_hold_no_sampled_value(tmp_path, capsys):
    out = tmp_path / "out"
    main(["scan", str(SAMPLE_DIR), "--out", str(out)])
    printed = capsys.readouterr().out
    platform = load(SAMPLE_DIR)
    reports = (out / "findings.json").read_text() + (out / "report.html").read_text()
    assert json.loads((out / "findings.json").read_text())["summary"]["by_rule"]["R4"] == 2
    for values in platform.samples.values():
        for value in values:
            digits = "".join(c for c in value if c.isdigit())
            for text in (value, digits):
                # Long enough to be a value, not a count or date that happens to appear
                if len(text) >= 9:
                    assert text not in reports, text
                    assert text not in printed, text


def test_r4_findings_carry_only_counts_never_a_masked_or_partial_value():
    platform = load(SAMPLE_DIR)
    findings = r4(platform)
    assert findings
    tails = set()
    for values in platform.samples.values():
        for value in values:
            digits = "".join(c for c in value if c.isdigit())
            if len(digits) >= 9:
                tails.add(digits[-4:])
    for f in findings:
        # Exactly the fields ADR 0006 allows: a new field needs a decision, not just code
        assert set(f.evidence) == {
            "column",
            "owner",
            "declared",
            "effective",
            "implied",
            "detections",
        }
        text = json.dumps([f.summary, f.evidence, f.remediation])
        assert not any(tail in text for tail in tails), f.id


# --- Coverage: a quiet R4 is never mistaken for a clean one (principle 5) -----------------------


def scan_report(directory, tmp_path, capsys):
    out = tmp_path / "out"
    main(["scan", str(directory), "--out", str(out)])
    report = json.loads((out / "findings.json").read_text())
    return report, (out / "report.html").read_text(), capsys.readouterr().out


def test_without_samples_r4_is_reported_as_not_run(inputs, tmp_path, capsys):
    report, html, printed = scan_report(inputs, tmp_path, capsys)
    assert report["summary"]["by_rule"]["R4"] is None
    assert report["summary"]["r4_coverage"]["ran"] is False
    assert "R4 not run" in printed
    assert "R4 did not run: no samples.csv was supplied" in printed
    assert "not run" in html and "R4 did not run" in html


def test_empty_report_names_only_the_rules_that_ran():
    assert "none of R1-R3 found a risk" in empty_note(r4_ran=False)
    assert "R4 did not run" in empty_note(r4_ran=False)
    assert "none of R1-R4 found a risk" in empty_note(r4_ran=True)
    assert "did not run" not in empty_note(r4_ran=True)


def test_columns_with_too_few_distinct_samples_are_listed(inputs, tmp_path, capsys):
    append(inputs, "samples.csv", "dataset,column,value")
    for value in (TFN, TFN, TFN):  # three rows, one distinct value
        append(inputs, "samples.csv", f"mart_customer,tfn_hash,{value}")
    for value in TFNS[:3]:
        append(inputs, "samples.csv", f"raw_customer,tfn,{value}")
    report, html, printed = scan_report(inputs, tmp_path, capsys)
    coverage = report["summary"]["r4_coverage"]
    assert coverage == {
        "ran": True,
        "columns_judged": 1,
        "too_few_samples": ["mart_customer.tfn_hash"],
        "min_distinct_samples": 3,
    }
    assert report["summary"]["by_rule"]["R4"] == 0
    assert "could not judge 1 column(s)" in printed and "mart_customer.tfn_hash" in printed
    assert "It could not judge 1 with fewer than 3" in html


def test_header_only_samples_file_means_r4_ran_on_nothing(inputs, tmp_path, capsys):
    append(inputs, "samples.csv", "dataset,column,value")
    report, _, printed = scan_report(inputs, tmp_path, capsys)
    assert report["summary"]["r4_coverage"]["ran"] is True
    assert report["summary"]["r4_coverage"]["columns_judged"] == 0
    assert "R4 0" in printed


def test_sample_data_judges_every_sampled_column():
    coverage = r4_coverage(load(SAMPLE_DIR))
    assert coverage["ran"] and coverage["columns_judged"] == 7
    assert coverage["too_few_samples"] == []
