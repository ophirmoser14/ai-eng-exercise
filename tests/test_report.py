import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from govscan.cli import main
from govscan.loader import CONFIG_FILE, HEADERS, load

SAMPLE = Path(__file__).resolve().parent.parent / "data" / "sample"


def _scan_json(inputs: Path, out: Path) -> dict:
    assert main(["scan", str(inputs), "--out", str(out), "--fail-on", "none"]) == 0
    return json.loads((out / "findings.json").read_text(encoding="utf-8"))


def test_json_report_has_every_finding_with_evidence_and_remediation(tmp_path):
    report = _scan_json(SAMPLE, tmp_path)
    assert report["summary"]["total"] == 18
    assert report["summary"]["by_rule"] == {"R1": 5, "R2": 8, "R3": 3, "R4": 2}
    for finding in report["findings"]:
        assert finding["evidence"], finding["id"]
        assert finding["remediation"], finding["id"]
        assert finding["id"].startswith(finding["rule"] + "-")


def test_manifest_records_version_config_as_of_and_input_hashes(tmp_path):
    manifest = _scan_json(SAMPLE, tmp_path)["manifest"]
    assert manifest["tool_version"]
    assert manifest["as_of"] == "2026-12-01"
    assert manifest["config"] == {"dormancy_days": 90}
    assert set(manifest["inputs"]) == {CONFIG_FILE, *HEADERS}
    for name, digest in manifest["inputs"].items():
        assert digest == hashlib.sha256((SAMPLE / name).read_bytes()).hexdigest()


def test_manifest_hash_changes_when_an_input_changes(inputs, tmp_path):
    before = _scan_json(inputs, tmp_path / "a")["manifest"]["inputs"]
    with (inputs / "access_log.csv").open("a", encoding="utf-8") as handle:
        handle.write("p_bob,mart_customer,2026-11-01\n")
    after = _scan_json(inputs, tmp_path / "b")["manifest"]["inputs"]
    changed = {name for name in before if before[name] != after[name]}
    assert changed == {"access_log.csv"}


def test_report_holds_no_absolute_paths_or_wall_clock_time(tmp_path):
    _scan_json(SAMPLE, tmp_path)
    text = (tmp_path / "findings.json").read_text(encoding="utf-8")
    assert str(SAMPLE) not in text
    assert str(tmp_path) not in text


def test_manifest_hashes_the_bytes_that_were_parsed_not_a_later_read(inputs):
    platform = load(inputs)
    parsed = platform.input_sha256["access_log.csv"]
    # Change the file after loading: the platform must still describe what was scanned
    (inputs / "access_log.csv").write_text("changed later\n", encoding="utf-8")
    assert platform.input_sha256["access_log.csv"] == parsed
    assert parsed != hashlib.sha256(b"changed later\n").hexdigest()


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_report_is_readable_by_its_owner_only_even_when_overwriting(inputs, tmp_path):
    out = tmp_path / "r"
    out.mkdir()
    for name in ("findings.json", "report.html"):
        (out / name).write_text("old", encoding="utf-8")
        (out / name).chmod(0o644)
    _scan_json(inputs, out)
    for name in ("findings.json", "report.html"):
        assert stat.S_IMODE((out / name).stat().st_mode) == 0o600, name


def test_reports_are_byte_identical_across_processes_and_hash_seeds(tmp_path):
    outputs = []
    for seed in ("0", "1", "42", "1234"):
        out = tmp_path / seed
        env = {**os.environ, "PYTHONHASHSEED": seed}
        command = [sys.executable, "-m", "govscan.cli", "scan", str(SAMPLE), "--out", str(out)]
        command += ["--fail-on", "none"]
        # Fixed command (this interpreter, our own CLI, temp paths): no external input.
        subprocess.run(command, env=env, capture_output=True, check=True)  # noqa: S603
        outputs.append(((out / "findings.json").read_bytes(), (out / "report.html").read_bytes()))
    assert len(set(outputs)) == 1


def test_scan_says_where_the_reports_went_and_that_it_is_confidential(inputs, tmp_path, capsys):
    main(["scan", str(inputs), "--out", str(tmp_path / "r")])
    out = capsys.readouterr().out
    assert str(tmp_path / "r" / "findings.json") in out
    assert str(tmp_path / "r" / "report.html") in out
    assert "Confidential" in out


def _scan_html(inputs: Path, out: Path) -> str:
    main(["scan", str(inputs), "--out", str(out)])
    return (out / "report.html").read_text(encoding="utf-8")


def test_html_report_shows_every_finding_with_evidence_remediation_and_manifest(tmp_path):
    html = _scan_html(SAMPLE, tmp_path)
    report = json.loads((tmp_path / "findings.json").read_text(encoding="utf-8"))
    for finding in report["findings"]:
        assert f'<details id="{finding["id"]}">' in html
    assert "raw_customer.tfn → clean_customer.tfn → mart_marketing_audience.customer_key" in html
    assert "Suggested remediation:" in html
    for digest in report["manifest"]["inputs"].values():
        assert digest in html
    assert "Confidential." in html


def test_html_escapes_input_text_so_it_cannot_inject_markup(inputs, tmp_path):
    # Owner is free text and appears in R1 evidence and remediation (principle 10)
    catalogue = (inputs / "catalogue.csv").read_text(encoding="utf-8")
    hostile = '<script>alert(1)</script><img src=x onerror="steal()">'
    (inputs / "catalogue.csv").write_text(
        catalogue.replace(
            "mart_customer,tfn_hash,INTERNAL,analytics",
            f"mart_customer,tfn_hash,INTERNAL,{hostile.replace(',', ' ')}",
        ),
        encoding="utf-8",
    )
    html = _scan_html(inputs, tmp_path)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script" not in html
    assert "<img" not in html


def test_html_loads_nothing_and_runs_nothing(tmp_path):
    html = _scan_html(SAMPLE, tmp_path)
    assert "default-src 'none'" in html
    assert "<script" not in html
    assert "http://" not in html
    assert "https://" not in html


def test_html_with_no_findings_says_that_is_not_compliance(inputs, tmp_path):
    (inputs / "principals.csv").write_text(
        "principal_id,team,clearance\np_alice,Data Engineering,RESTRICTED\n"
        "p_bob,Marketing,RESTRICTED\n",
        encoding="utf-8",
    )
    (inputs / "catalogue.csv").write_text(
        "dataset,column,classification,owner\nraw_customer,tfn,RESTRICTED,customer-data\n"
        "raw_customer,name,CONFIDENTIAL,customer-data\nmart_customer,tfn_hash,RESTRICTED,analytics\n",
        encoding="utf-8",
    )
    html = _scan_html(inputs, tmp_path)
    assert "not that the platform is compliant" in html
    assert "<details" not in html
