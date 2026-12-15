"""Lineage graph: cycle check, effective classification and origin paths.

A column's effective classification is the maximum of its declared label and the effective
classification of every column upstream of it (ADR 0001). A dataset's declared and effective
levels are the maximum over its columns.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from govscan.loader import InputError
from govscan.models import Classification, ColumnRef, Platform


@dataclass(frozen=True)
class Lineage:
    """Effective classification of every catalogued column, with the graph it came from."""

    declared: dict[ColumnRef, Classification]
    effective: dict[ColumnRef, Classification]
    depth: dict[ColumnRef, int]
    upstream: dict[ColumnRef, tuple[ColumnRef, ...]]
    datasets_declared: dict[str, Classification]
    datasets_effective: dict[str, Classification]

    def dataset_declared(self, dataset: str) -> Classification:
        return _lookup(self.datasets_declared, dataset)

    def dataset_effective(self, dataset: str) -> Classification:
        return _lookup(self.datasets_effective, dataset)

    def origin_path(self, column: ColumnRef) -> tuple[ColumnRef, ...]:
        """The path from the origin of a column's effective level down to the column.

        The origin is the furthest-upstream column declared at the column's effective level:
        the one with the smallest depth, where depth is the most lineage hops from any column
        with no sources. Ties go to the alphabetically first column. Where several routes lead
        from the origin to the column, the shortest is used; among equally short routes, the one
        whose columns, read back from the flagged column, come first alphabetically.
        """
        level = self.effective[column]
        ancestors = self._ancestors(column) | {column}
        candidates = [c for c in ancestors if self.declared[c] is level]
        origin = min(candidates, key=lambda c: (self.depth[c], c))
        return self._shortest_path(origin, column)

    def _ancestors(self, column: ColumnRef) -> set[ColumnRef]:
        seen: set[ColumnRef] = set()
        stack = [column]
        while stack:
            for source in self.upstream[stack.pop()]:
                if source not in seen:
                    seen.add(source)
                    stack.append(source)
        return seen

    def _shortest_path(self, origin: ColumnRef, column: ColumnRef) -> tuple[ColumnRef, ...]:
        # Breadth-first search backwards from the column, visiting sources in alphabetical order.
        # The first route to reach the origin is the shortest and, among those, the one that is
        # alphabetically first when read back from the column.
        previous: dict[ColumnRef, ColumnRef | None] = {column: None}
        queue = deque([column])
        while queue:
            current = queue.popleft()
            if current == origin:
                break
            for source in self.upstream[current]:
                if source not in previous:
                    previous[source] = current
                    queue.append(source)
        path = [origin]
        while (step := previous[path[-1]]) is not None:
            path.append(step)
        return tuple(path)


def build_lineage(platform: Platform) -> Lineage:
    """Compute effective classification in topological order. Raises InputError on a cycle."""
    columns = sorted(platform.columns)
    upstream: dict[ColumnRef, list[ColumnRef]] = defaultdict(list)
    downstream: dict[ColumnRef, list[ColumnRef]] = defaultdict(list)
    for edge in platform.lineage:
        upstream[edge.target].append(edge.source)
        downstream[edge.source].append(edge.target)

    waiting = {c: len(set(upstream[c])) for c in columns}
    ready = deque(c for c in columns if waiting[c] == 0)
    declared = {c: platform.columns[c].declared for c in columns}
    effective = dict(declared)
    depth = dict.fromkeys(columns, 0)
    done = 0
    while ready:
        current = ready.popleft()
        done += 1
        for target in sorted(set(downstream[current])):
            effective[target] = max(effective[target], effective[current])
            depth[target] = max(depth[target], depth[current] + 1)
            waiting[target] -= 1
            if waiting[target] == 0:
                ready.append(target)

    if done < len(columns):
        stuck = {c for c, n in waiting.items() if n > 0}
        cycle = _find_cycle(stuck, upstream)
        raise InputError(["lineage.csv: lineage has a cycle: " + " -> ".join(map(str, cycle))])

    return Lineage(
        declared=declared,
        effective=effective,
        depth=depth,
        upstream={c: tuple(sorted(set(upstream[c]))) for c in columns},
        datasets_declared=_dataset_levels(declared),
        datasets_effective=_dataset_levels(effective),
    )


def _dataset_levels(levels: dict[ColumnRef, Classification]) -> dict[str, Classification]:
    result: dict[str, Classification] = {}
    for column, level in levels.items():
        result[column.dataset] = max(result.get(column.dataset, level), level)
    return result


def _lookup(levels: dict[str, Classification], dataset: str) -> Classification:
    try:
        return levels[dataset]
    except KeyError:
        raise KeyError(f"no such dataset {dataset!r} in the catalogue") from None


def _find_cycle(
    stuck: set[ColumnRef], upstream: dict[ColumnRef, list[ColumnRef]]
) -> list[ColumnRef]:
    """Walk upstream from a stuck column until a column repeats; that loop is a cycle."""
    current = min(stuck)
    order: list[ColumnRef] = []
    position: dict[ColumnRef, int] = {}
    while current not in position:
        position[current] = len(order)
        order.append(current)
        current = min(s for s in upstream[current] if s in stuck)
    loop = order[position[current] :]
    # Report in data-flow order (source -> target), starting from the alphabetically first
    # column so the message is the same on every run, and close the loop.
    loop.reverse()
    start = loop.index(min(loop))
    loop = loop[start:] + loop[:start]
    return [*loop, loop[0]]
