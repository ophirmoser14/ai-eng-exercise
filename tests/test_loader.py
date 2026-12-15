from datetime import date
from pathlib import Path

import pytest

from govscan.loader import InputError, load
from govscan.models import Classification, ColumnRef, GranteeType
from tests.conftest import append


def errors_for(directory: Path) -> list[str]:
    with pytest.raises(InputError) as info:
        load(directory)
    return info.value.errors


def test_valid_inputs_load(inputs):
    platform = load(inputs)
    assert platform.config.as_of == date(2026, 12, 1)
    assert platform.datasets == {"raw_customer", "mart_customer"}
    assert platform.roles == {"marketing_analyst"}
    assert platform.columns[ColumnRef("raw_customer", "tfn")].declared is Classification.RESTRICTED
    assert platform.principals["p_bob"].clearance is Classification.INTERNAL
    assert {g.grantee_type for g in platform.grants} == {GranteeType.PRINCIPAL, GranteeType.ROLE}
    assert len(platform.access_events) == 2


def test_output_order_does_not_depend_on_input_order(inputs, tmp_path_factory):
    shuffled = tmp_path_factory.mktemp("shuffled")
    for path in inputs.iterdir():
        lines = path.read_text().splitlines()
        body = lines[1:] if path.suffix == ".csv" else []
        header = lines[:1] if path.suffix == ".csv" else lines
        (shuffled / path.name).write_text("\n".join(header + body[::-1]) + "\n")
    assert load(inputs) == load(shuffled)


def test_csv_saved_by_excel_with_byte_order_mark_loads(inputs):
    path = inputs / "catalogue.csv"
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
    assert len(load(inputs).columns) == 3


def test_dormancy_defaults_to_90_days(inputs):
    (inputs / "scan.yaml").write_text("as_of: 2026-12-01\n")
    assert load(inputs).config.dormancy_days == 90


def test_every_error_is_reported_together(inputs):
    append(inputs, "catalogue.csv", "raw_customer,dob,SECRET,customer-data")
    append(inputs, "access_log.csv", "p_nobody,raw_customer,2026-11-01")
    errors = errors_for(inputs)
    assert len(errors) == 2
    assert "catalogue.csv line 5: classification: unknown classification 'SECRET'" in errors[0]
    assert "access_log.csv line 4: principal p_nobody is not in principals.csv" in errors[1]


@pytest.mark.parametrize(
    ("name", "line", "expected"),
    [
        ("catalogue.csv", "raw_customer,tfn,RESTRICTED,customer-data", "duplicate column"),
        ("catalogue.csv", "raw_customer,email,restricted,x", "unknown classification"),
        ("catalogue.csv", "raw<script>,email,PUBLIC,x", "must be non-empty and use only"),
        ("catalogue.csv", "raw_customer,email,PUBLIC, padded", "no leading/trailing spaces"),
        ("catalogue.csv", "raw_customer,email,PUBLIC", "expected 4 fields, got 3"),
        ("lineage.csv", "raw_customer,tfn,mart_customer,tfn_hash", "duplicate lineage edge"),
        (
            "lineage.csv",
            "raw_customer,dob,mart_customer,tfn_hash",
            "source column raw_customer.dob",
        ),
        ("lineage.csv", "raw_customer,tfn,report,tfn", "target column report.tfn"),
        ("lineage.csv", "raw_customer,name,raw_customer,name", "cannot be its own source"),
        ("principals.csv", "p_alice,Risk,PUBLIC", "duplicate principal"),
        ("principals.csv", "p_carol,Risk,TOP_SECRET", "unknown classification"),
        ("roles.csv", "p_bob,marketing_analyst", "duplicate membership"),
        ("roles.csv", "p_nobody,admin", "principal p_nobody is not in principals.csv"),
        ("grants.csv", "principal,p_alice,raw_customer,2025-02-01", "duplicate grant"),
        ("grants.csv", "principal,p_nobody,raw_customer,2025-02-01", "is not in principals.csv"),
        ("grants.csv", "role,no_such_role,raw_customer,2025-02-01", "is not in roles.csv"),
        ("grants.csv", "role,p_alice,raw_customer,2025-02-01", "role p_alice is not in roles.csv"),
        ("grants.csv", "group,p_alice,raw_customer,2025-02-01", "must be 'principal' or 'role'"),
        ("grants.csv", "principal,p_bob,no_such_table,2025-02-01", "dataset no_such_table"),
        ("grants.csv", "principal,p_bob,raw_customer,01/02/2025", "YYYY-MM-DD"),
        ("access_log.csv", "p_alice,raw_customer,20261101", "YYYY-MM-DD"),
        ("access_log.csv", "p_alice,raw_customer,2026-02-30", "not a valid date"),
        ("access_log.csv", "p_alice,no_such_table,2026-11-01", "dataset no_such_table"),
    ],
)
def test_invalid_rows_are_rejected(inputs, name, line, expected):
    append(inputs, name, line)
    errors = errors_for(inputs)
    assert len(errors) == 1, errors
    assert errors[0].startswith(name)
    assert expected in errors[0]


def test_missing_file_is_rejected(inputs):
    (inputs / "grants.csv").unlink()
    assert any(e == "grants.csv: file not found" for e in errors_for(inputs))


def test_wrong_header_is_rejected(inputs):
    (inputs / "principals.csv").write_text("id,team,clearance\np_alice,Risk,PUBLIC\n")
    assert any(
        "principals.csv: header must be principal_id,team,clearance" in e
        for e in errors_for(inputs)
    )


def test_malformed_csv_is_rejected(inputs):
    append(inputs, "catalogue.csv", 'raw_customer,"unterminated,PUBLIC,x')
    assert any("malformed CSV" in e for e in errors_for(inputs))


def test_empty_catalogue_is_rejected(inputs):
    for name in ["lineage.csv", "grants.csv", "access_log.csv", "catalogue.csv"]:
        (inputs / name).write_text((inputs / name).read_text().splitlines()[0] + "\n")
    assert errors_for(inputs) == ["catalogue.csv: contains no columns"]


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("dormancy_days: 90\n", "as_of is required"),
        ("as_of: 2026-13-01\n", "invalid YAML"),
        ("as_of: 2026-12-01T10:00:00\n", "as_of is required and must be a date"),
        ("as_of: '2026-12-1'\n", "YYYY-MM-DD"),
        ("as_of: 2026-12-01\nseverity: high\n", "unknown setting(s): severity"),
        ("as_of: 2026-12-01\ndormancy_days: 0\n", "positive whole number"),
        ("as_of: 2026-12-01\ndormancy_days: true\n", "positive whole number"),
        ("as_of: 2026-12-01\ndormancy_days: 30.5\n", "positive whole number"),
        ("- 2026-12-01\n", "must be a mapping"),
        ("as_of: [unclosed\n", "invalid YAML"),
        ("as_of: !!python/object/apply:os.system ['echo pwned']\n", "invalid YAML"),
    ],
)
def test_invalid_config_is_rejected(inputs, content, expected):
    (inputs / "scan.yaml").write_text(content)
    errors = errors_for(inputs)
    assert any(e.startswith("scan.yaml") and expected in e for e in errors), errors


def test_csv_that_is_not_utf8_is_reported_not_crashed(inputs):
    (inputs / "principals.csv").write_bytes(b"principal_id,team,clearance\np_\xff,Ops,INTERNAL\n")
    with pytest.raises(InputError, match="principals.csv: not valid UTF-8"):
        load(inputs)
