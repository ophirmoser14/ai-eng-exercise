"""The sample data loads, and the answer key is consistent with it.

These tests check the answer key's integrity, not the rules: the rules are measured against it
from session 3.
"""

from collections import Counter

import pytest

from govscan.loader import load
from govscan.models import Classification, ColumnRef, GranteeType, Severity
from tests.answer_key import SAMPLE_DIR, load_answer_key


@pytest.fixture(scope="module")
def platform():
    return load(SAMPLE_DIR)


@pytest.fixture(scope="module")
def key():
    return load_answer_key()


def test_sample_data_is_valid_and_of_the_planned_size(platform):
    assert len(platform.datasets) == 17
    assert len(platform.principals) == 22
    assert len(platform.roles) == 5


def test_answer_key_as_of_matches_scan_config(platform, key):
    as_of, _, _ = key
    assert as_of == platform.config.as_of


def test_answer_key_covers_every_rule_and_uses_valid_severities(key):
    _, expected, _ = key
    assert Counter(e.rule for e in expected) == {"R1": 5, "R2": 8, "R3": 3, "R4": 2}
    for e in expected:
        assert e.severity in Severity.__members__, e


def test_no_subject_is_listed_twice_or_both_expected_and_clean(key):
    _, expected, clean = key
    expected_subjects = [(e.rule, e.subject) for e in expected]
    clean_subjects = [(c.rule, c.subject) for c in clean]
    assert len(set(expected_subjects)) == len(expected_subjects)
    assert len(set(clean_subjects)) == len(clean_subjects)
    assert not set(expected_subjects) & set(clean_subjects)


def test_every_subject_exists_in_the_sample_data(platform, key):
    _, expected, clean = key
    for item in [*expected, *clean]:
        if item.rule in ("R1", "R4"):
            dataset, column = item.subject[0].split(".")
            assert ColumnRef(dataset, column) in platform.columns, item
            if item.rule == "R4":
                # An R4 case means nothing unless the column has sampled values to judge
                assert platform.samples.get(ColumnRef(dataset, column)), item
        else:
            principal, dataset = item.subject
            assert principal in platform.principals, item
            assert dataset in platform.datasets, item


def test_every_access_path_in_the_key_exists(platform, key):
    _, expected, _ = key
    for e in expected:
        if e.rule in ("R1", "R4"):
            continue
        principal, dataset = e.subject
        for path in e.details["access_paths"]:
            if path == "direct":
                grantee_type, grantee = GranteeType.PRINCIPAL, principal
            else:
                kind, grantee = path.split(":")
                assert kind == "role", e
                grantee_type = GranteeType.ROLE
                assert any(
                    m.principal_id == principal and m.role == grantee for m in platform.memberships
                ), e
            assert any(
                g.grantee_type is grantee_type and g.grantee == grantee and g.dataset == dataset
                for g in platform.grants
            ), (e, path)


def _ref(text):
    dataset, column = text.split(".")
    return ColumnRef(dataset, column)


def test_every_r1_lineage_path_follows_real_edges_from_its_origin(platform, key):
    _, expected, _ = key
    edges = {(e.source, e.target) for e in platform.lineage}
    for e in (e for e in expected if e.rule == "R1"):
        path = [_ref(c) for c in e.details["lineage_path"]]
        assert path[-1] == _ref(e.subject[0]), e
        assert all((a, b) in edges for a, b in zip(path, path[1:], strict=False)), e
        effective = Classification.parse(e.details["effective"])
        origin = platform.columns[path[0]]
        assert origin.declared is effective, e
        assert not any(target == path[0] for _, target in edges), f"origin has upstream: {e}"
        assert platform.columns[path[-1]].declared < effective, e
