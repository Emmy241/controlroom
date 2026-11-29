"""Asset dependency graph rules (PLAN §1.9). Pure functions, no I/O.

An edge `from -> to` means "`from` depends on `to`" (a payments service depends on its
database). The graph must stay acyclic: a cycle would make impact reasoning ("what breaks if
this fails?") loop forever and usually means data-entry error.
"""

from __future__ import annotations

from collections.abc import Hashable, Iterable


class DependencyError(ValueError):
    """The proposed edge is not allowed; the message is safe to show to the user."""


def check_new_edge[N: Hashable](edges: Iterable[tuple[N, N]], new_from: N, new_to: N) -> None:
    """Raise DependencyError if `new_from -> new_to` is a self-edge, a duplicate, or would
    close a cycle (i.e. `new_to` can already reach `new_from`)."""
    if new_from == new_to:
        raise DependencyError("An asset cannot depend on itself.")
    adjacency: dict[N, set[N]] = {}
    for a, b in edges:
        adjacency.setdefault(a, set()).add(b)
    if new_to in adjacency.get(new_from, set()):
        raise DependencyError("This dependency already exists.")
    if find_path(adjacency, new_to, new_from) is not None:
        raise DependencyError("This dependency would create a cycle.")


def find_path[N: Hashable](adjacency: dict[N, set[N]], start: N, goal: N) -> list[N] | None:
    """Iterative depth-first search; returns one path from start to goal, or None."""
    stack: list[tuple[N, list[N]]] = [(start, [start])]
    seen: set[N] = set()
    while stack:
        node, path = stack.pop()
        if node == goal:
            return path
        if node in seen:
            continue
        seen.add(node)
        for nxt in adjacency.get(node, ()):
            if nxt not in seen:
                stack.append((nxt, [*path, nxt]))
    return None
