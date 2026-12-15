"""Rule behaviour on small hand-built platforms, for cases the sample data does not isolate."""

from __future__ import annotations

from datetime import date

from govscan.lineage import build_lineage
from govscan.models import (
    AccessEvent,
    CatalogueColumn,
    Classification,
    ColumnRef,
    Grant,
    GranteeType,
    LineageEdge,
    Platform,
    Principal,
    RoleMembership,
    ScanConfig,
    Severity,
)
from govscan.rules import Finding, run_rules
from govscan.rules.base import access_paths

AS_OF = date(2026, 12, 1)
INT, CONF, REST = (
    Classification.INTERNAL,
    Classification.CONFIDENTIAL,
    Classification.RESTRICTED,
)


def make(
    labels: dict[str, Classification],
    edges=(),
    principals: dict[str, Classification] | None = None,
    memberships=(),
    grants=(),
    events=(),
) -> Platform:
    def ref(text):
        return ColumnRef(*text.split("."))

    return Platform(
        config=ScanConfig(as_of=AS_OF, dormancy_days=90),
        columns={ref(c): CatalogueColumn(ref(c), lvl, "owner") for c, lvl in labels.items()},
        lineage=tuple(LineageEdge(ref(s), ref(t)) for s, t in edges),
        principals={p: Principal(p, "team", c) for p, c in (principals or {}).items()},
        memberships=tuple(RoleMembership(p, r) for p, r in memberships),
        grants=tuple(Grant(GranteeType(t), g, d, day) for t, g, d, day in grants),
        access_events=tuple(AccessEvent(p, d, day) for p, d, day in events),
    )


def scan(platform: Platform) -> list[Finding]:
    return run_rules(platform, build_lineage(platform))


def test_grant_dated_after_as_of_gives_no_access():
    platform = make(
        {"secret.x": REST},
        principals={"p_a": INT},
        grants=[("principal", "p_a", "secret", date(2026, 12, 2))],
    )
    assert access_paths(platform) == {}
    assert scan(platform) == []


def test_grant_dated_on_as_of_counts():
    platform = make(
        {"secret.x": REST},
        principals={"p_a": INT},
        grants=[("principal", "p_a", "secret", AS_OF)],
    )
    assert [f.rule for f in scan(platform)] == ["R2", "R3"]


def test_r1_gap_of_one_is_not_stepped_up_and_gap_of_two_is():
    platform = make(
        {"src.a": REST, "one.a": CONF, "two.a": INT},
        [("src.a", "one.a"), ("src.a", "two.a")],
    )
    severity = {f.subject[0]: f.severity for f in scan(platform)}
    assert severity == {"one.a": Severity.HIGH, "two.a": Severity.CRITICAL}


def test_r2_without_leakage_is_not_stepped_up_and_has_no_related_findings():
    platform = make(
        {"ds.x": CONF},
        principals={"p_a": INT},
        grants=[("principal", "p_a", "ds", AS_OF)],
        events=[("p_a", "ds", AS_OF)],
    )
    (finding,) = scan(platform)
    assert finding.severity is Severity.MEDIUM
    assert finding.evidence["caused_by_leakage"] is False
    assert finding.evidence["related_findings"] == []


def test_r2_below_declared_level_is_not_caused_by_leakage_even_if_the_dataset_leaks():
    # Declared CONFIDENTIAL, effectively RESTRICTED; an INTERNAL principal is over-privileged
    # whatever the leak, so the finding is not stepped up.
    platform = make(
        {"src.x": REST, "ds.x": CONF},
        [("src.x", "ds.x")],
        principals={"p_a": INT},
        grants=[("principal", "p_a", "ds", AS_OF)],
        events=[("p_a", "ds", AS_OF)],
    )
    (r2,) = [f for f in scan(platform) if f.rule == "R2"]
    assert r2.evidence["caused_by_leakage"] is False
    assert r2.severity is Severity.HIGH
    assert len(r2.evidence["related_findings"]) == 1


def test_access_through_two_roles_and_directly_is_one_finding_listing_every_path():
    platform = make(
        {"ds.x": REST},
        principals={"p_a": CONF},
        memberships=[("p_a", "r_one"), ("p_a", "r_two")],
        grants=[
            ("role", "r_two", "ds", AS_OF),
            ("principal", "p_a", "ds", AS_OF),
            ("role", "r_one", "ds", AS_OF),
        ],
        events=[("p_a", "ds", AS_OF)],
    )
    (finding,) = scan(platform)
    assert finding.evidence["access_paths"] == ["direct", "role:r_one", "role:r_two"]


def test_r3_ignores_internal_and_public_datasets():
    platform = make(
        {"ds.x": INT},
        principals={"p_a": REST},
        grants=[("principal", "p_a", "ds", date(2020, 1, 1))],
    )
    assert scan(platform) == []


def test_r3_uses_effective_level_so_a_leaked_dataset_counts():
    platform = make(
        {"src.x": REST, "ds.x": INT},
        [("src.x", "ds.x")],
        principals={"p_a": REST},
        grants=[("principal", "p_a", "ds", date(2020, 1, 1))],
    )
    r3 = [f for f in scan(platform) if f.rule == "R3"]
    assert len(r3) == 1 and r3[0].severity is Severity.MEDIUM


def test_r3_window_boundaries():
    def last_used(day):
        return make(
            {"ds.x": CONF},
            principals={"p_a": REST},
            grants=[("principal", "p_a", "ds", date(2020, 1, 1))],
            events=[("p_a", "ds", day)],
        )

    assert scan(last_used(date(2026, 9, 2))) == []  # first day of the window
    assert len(scan(last_used(date(2026, 9, 1)))) == 1  # the day before
    assert len(scan(last_used(date(2026, 12, 2)))) == 1  # after as_of: ignored


def test_finding_id_depends_only_on_rule_and_subject():
    a = Finding("R2", ("p_a", "ds"), Severity.LOW, "one", {}, "x")
    b = Finding("R2", ("p_a", "ds"), Severity.HIGH, "two", {"k": 1}, "y")
    c = Finding("R3", ("p_a", "ds"), Severity.LOW, "one", {}, "x")
    assert a.id == b.id != c.id
    assert a.id.startswith("R2-") and len(a.id) == 11


def test_evidence_holds_only_json_safe_values():
    platform = make(
        {"src.x": REST, "ds.x": INT},
        [("src.x", "ds.x")],
        principals={"p_a": INT},
        grants=[("principal", "p_a", "ds", date(2020, 1, 1))],
    )
    for finding in scan(platform):
        for value in finding.evidence.values():
            items = value if isinstance(value, list) else [value]
            assert all(v is None or isinstance(v, (str, bool)) for v in items), finding
