from govscan.cli import main
from tests.conftest import append


def test_scan_reports_valid_inputs(inputs, capsys):
    assert main(["scan", str(inputs)]) == 0
    assert "Inputs valid: 2 datasets, 3 columns" in capsys.readouterr().out


def test_scan_fails_with_exit_code_2_on_invalid_inputs(inputs, capsys):
    append(inputs, "catalogue.csv", "raw_customer,dob,SECRET,customer-data")
    assert main(["scan", str(inputs)]) == 2
    assert "unknown classification 'SECRET'" in capsys.readouterr().err
