from govscan.cli import main
from tests.conftest import append


def test_scan_reports_valid_inputs(inputs, capsys):
    # Exit 1: the scan works, and its default gate fails because findings are untriaged
    assert main(["scan", str(inputs), "--out", str(inputs / "out")]) == 1
    assert "Inputs valid: 2 datasets, 3 columns" in capsys.readouterr().out


def test_scan_fails_with_exit_code_2_on_invalid_inputs(inputs, capsys):
    append(inputs, "catalogue.csv", "raw_customer,dob,SECRET,customer-data")
    assert main(["scan", str(inputs), "--out", str(inputs / "out")]) == 2
    assert "unknown classification 'SECRET'" in capsys.readouterr().err


def test_scan_prints_a_findings_table_with_ids_and_subjects(inputs, capsys):
    assert main(["scan", str(inputs), "--out", str(inputs / "out")]) == 1
    out = capsys.readouterr().out
    assert "2 findings (R1 1, R2 1, R3 0, R4 not run); 2 untriaged" in out
    assert "mart_customer.tfn_hash" in out
    assert "p_bob on mart_customer" in out


def test_scan_with_no_findings_says_that_is_not_compliance(inputs, capsys):
    (inputs / "catalogue.csv").write_text(
        "dataset,column,classification,owner\n"
        "raw_customer,tfn,RESTRICTED,customer-data\n"
        "raw_customer,name,CONFIDENTIAL,customer-data\n"
        "mart_customer,tfn_hash,RESTRICTED,analytics\n",
        encoding="utf-8",
    )
    (inputs / "principals.csv").write_text(
        "principal_id,team,clearance\np_alice,Data Engineering,RESTRICTED\n"
        "p_bob,Marketing,RESTRICTED\n",
        encoding="utf-8",
    )
    assert main(["scan", str(inputs), "--out", str(inputs / "out")]) == 0
    assert "not that the platform is compliant" in capsys.readouterr().out
