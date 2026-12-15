"""Lineage engine: effective classification, cycle detection and origin paths."""

from __future__ import annotations

from datetime import date

import pytest

from govscan.lineage import build_lineage
from govscan.loader import InputError, load
from govscan.models import (
    CatalogueColumn,
    Classification,
    ColumnRef,
    LineageEdge,
    Platform,
    ScanConfig,
)
from tests.answer_key import SAMPLE_DIR

PUB, INT, CONF, REST = (
    Classification.PUBLIC,
    Classification.INTERNAL,
    Classification.CONFIDENTIAL,
    Classification.RESTRICTED,
)


def ref(text: str) -> ColumnRef:
    dataset, column = text.split(".")
    return ColumnRef(dataset, column)


def platform(labels: dict[str, Classification], edges: list[tuple[str, str]]) -> Platform:
    columns = {ref(c): CatalogueColumn(ref(c), level, "owner") for c, level in labels.items()}
    return Platform(
        config=ScanConfig(as_of=date(2026, 12, 1)),
        columns=columns,
        lineage=tuple(LineageEdge(ref(s), ref(t)) for s, t in edges),
        principals={},
        memberships=(),
        grants=(),
        access_events=(),
    )


def test_column_without_lineage_keeps_its_declared_label():
    lineage = build_lineage(platform({"a.x": CONF}, []))
    assert lineage.effective[ref("a.x")] is CONF


def test_label_propagates_across_several_hops():
    labels = {"a.x": REST, "b.x": INT, "c.x": PUB, "d.x": PUB}
    edges = [("a.x", "b.x"), ("b.x", "c.x"), ("c.x", "d.x")]
    lineage = build_lineage(platform(labels, edges))
    assert [lineage.effective[ref(c)] for c in labels] == [REST, REST, REST, REST]


def test_effective_level_is_the_highest_of_several_sources():
    labels = {"a.low": INT, "a.high": CONF, "b.x": INT}
    edges = [("a.low", "b.x"), ("a.high", "b.x")]
    assert build_lineage(platform(labels, edges)).effective[ref("b.x")] is CONF


def test_labelling_above_the_source_is_kept():
    lineage = build_lineage(platform({"a.x": INT, "b.x": CONF}, [("a.x", "b.x")]))
    assert lineage.effective[ref("b.x")] is CONF


def test_propagation_does_not_flow_upstream():
    lineage = build_lineage(platform({"a.x": PUB, "b.x": REST}, [("a.x", "b.x")]))
    assert lineage.effective[ref("a.x")] is PUB


def test_dataset_levels_are_the_maximum_over_its_columns():
    labels = {"src.secret": REST, "mart.key": INT, "mart.count": PUB}
    lineage = build_lineage(platform(labels, [("src.secret", "mart.key")]))
    assert lineage.dataset_declared("mart") is INT
    assert lineage.dataset_effective("mart") is REST


def test_cycle_stops_the_run_and_names_the_columns():
    labels = {"a.x": INT, "b.x": INT, "c.x": INT, "d.x": INT}
    edges = [("d.x", "a.x"), ("a.x", "b.x"), ("b.x", "c.x"), ("c.x", "a.x")]
    with pytest.raises(InputError) as caught:
        build_lineage(platform(labels, edges))
    message = caught.value.errors[0]
    assert "cycle" in message
    assert "a.x -> b.x -> c.x -> a.x" in message
    assert "d.x" not in message


def test_cycle_in_input_files_is_reported(inputs):
    (inputs / "lineage.csv").write_text(
        "source_dataset,source_column,target_dataset,target_column\n"
        "raw_customer,tfn,mart_customer,tfn_hash\n"
        "mart_customer,tfn_hash,raw_customer,tfn\n",
        encoding="utf-8",
    )
    with pytest.raises(InputError, match="cycle"):
        build_lineage(load(inputs))


def test_origin_path_runs_from_the_highest_source_to_the_column():
    labels = {"a.x": REST, "b.x": REST, "c.x": INT, "other.y": INT}
    edges = [("a.x", "b.x"), ("b.x", "c.x"), ("other.y", "c.x")]
    path = build_lineage(platform(labels, edges)).origin_path(ref("c.x"))
    assert path == (ref("a.x"), ref("b.x"), ref("c.x"))


def test_origin_ties_go_to_the_alphabetically_first_column():
    labels = {"z.x": REST, "a.x": REST, "t.x": INT}
    edges = [("z.x", "t.x"), ("a.x", "t.x")]
    path = build_lineage(platform(labels, edges)).origin_path(ref("t.x"))
    assert path == (ref("a.x"), ref("t.x"))


def test_origin_prefers_the_furthest_upstream_over_alphabetical_order():
    # b.x is upstream of a.x, so it is the origin even though a.x sorts first.
    labels = {"b.x": REST, "a.x": REST, "t.x": INT}
    path = build_lineage(platform(labels, [("b.x", "a.x"), ("a.x", "t.x")])).origin_path(ref("t.x"))
    assert path == (ref("b.x"), ref("a.x"), ref("t.x"))


def test_depth_counts_the_longest_route_so_a_shortcut_does_not_make_a_column_upstream():
    # c1 is one hop from the root by a shortcut but three hops by the long route (depth 3);
    # c2 is two hops (depth 2). c2 is the origin. Counting fewest hops would pick c1.
    labels = {
        "root.x": PUB, "m1.x": PUB, "m2.x": PUB, "m3.x": PUB,
        "c1.x": REST, "c2.x": REST, "t.x": INT,
    }  # fmt: skip
    edges = [
        ("root.x", "c1.x"), ("root.x", "m1.x"), ("m1.x", "m2.x"), ("m2.x", "c1.x"),
        ("root.x", "m3.x"), ("m3.x", "c2.x"),
        ("c1.x", "t.x"), ("c2.x", "t.x"),
    ]  # fmt: skip
    lineage = build_lineage(platform(labels, edges))
    assert lineage.depth[ref("c1.x")] == 3
    assert lineage.depth[ref("c2.x")] == 2
    assert lineage.origin_path(ref("t.x")) == (ref("c2.x"), ref("t.x"))


def test_equally_short_routes_are_chosen_reading_back_from_the_column():
    # Two routes of three hops: o -> a -> z -> t and o -> b -> y -> t. Read back from t, y comes
    # before z, so the second route is shown (reading forward from o would pick the first).
    labels = {"o.x": REST, "a.x": REST, "z.x": INT, "b.x": REST, "y.x": INT, "t.x": INT}
    edges = [("o.x", "a.x"), ("a.x", "z.x"), ("z.x", "t.x"), ("o.x", "b.x"), ("b.x", "y.x")]
    edges.append(("y.x", "t.x"))
    path = build_lineage(platform(labels, edges)).origin_path(ref("t.x"))
    assert path == (ref("o.x"), ref("b.x"), ref("y.x"), ref("t.x"))


def test_unknown_dataset_gives_a_clear_error():
    lineage = build_lineage(platform({"a.x": INT}, []))
    with pytest.raises(KeyError, match="no such dataset 'missing'"):
        lineage.dataset_effective("missing")


def test_origin_path_takes_the_shortest_route():
    labels = {"a.x": REST, "b.x": INT, "c.x": INT, "t.x": INT}
    edges = [("a.x", "b.x"), ("b.x", "c.x"), ("c.x", "t.x"), ("a.x", "t.x")]
    path = build_lineage(platform(labels, edges)).origin_path(ref("t.x"))
    assert path == (ref("a.x"), ref("t.x"))


def test_sample_data_lineage_has_no_cycle_and_leaks_the_tfn():
    lineage = build_lineage(load(SAMPLE_DIR))
    assert lineage.effective[ref("report_campaign_results.customer_key")] is REST
    assert lineage.dataset_effective("mart_marketing_audience") is REST
    assert lineage.dataset_declared("mart_marketing_audience") is INT
