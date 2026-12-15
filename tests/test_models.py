import pytest

from govscan.models import Classification, Severity


def test_classifications_are_ordered():
    assert (
        Classification.PUBLIC
        < Classification.INTERNAL
        < Classification.CONFIDENTIAL
        < Classification.RESTRICTED
    )


def test_parse_accepts_exact_labels_only():
    assert Classification.parse("RESTRICTED") is Classification.RESTRICTED
    for bad in ["restricted", "SECRET", "", " RESTRICTED"]:
        with pytest.raises(ValueError, match="unknown classification"):
            Classification.parse(bad)


def test_severity_step_up_caps_at_critical():
    assert Severity.LOW.step_up() is Severity.MEDIUM
    assert Severity.HIGH.step_up() is Severity.CRITICAL
    assert Severity.CRITICAL.step_up() is Severity.CRITICAL
