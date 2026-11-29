"""Pure domain rules for the register (M2): dependency cycles and the framework catalog."""

from __future__ import annotations

import re

import pytest

from app.domain.dependencies import DependencyError, check_new_edge, find_path
from app.seed.frameworks import CATALOG_V1, ISO, NIST


def test_self_edge_rejected() -> None:
    with pytest.raises(DependencyError, match="itself"):
        check_new_edge([], "a", "a")


def test_duplicate_edge_rejected() -> None:
    with pytest.raises(DependencyError, match="already exists"):
        check_new_edge([("a", "b")], "a", "b")


@pytest.mark.parametrize(
    ("edges", "new"),
    [
        ([("a", "b")], ("b", "a")),  # two-node cycle
        ([("a", "b"), ("b", "c")], ("c", "a")),  # three-node cycle
        ([("a", "b"), ("b", "c"), ("c", "d"), ("x", "d")], ("d", "a")),  # long chain
    ],
)
def test_cycles_rejected(edges: list[tuple[str, str]], new: tuple[str, str]) -> None:
    with pytest.raises(DependencyError, match="cycle"):
        check_new_edge(edges, *new)


@pytest.mark.parametrize(
    ("edges", "new"),
    [
        ([], ("a", "b")),
        ([("a", "b")], ("a", "c")),
        ([("a", "b"), ("c", "b")], ("a", "c")),  # diamond, still acyclic
        ([("a", "b"), ("b", "c")], ("a", "c")),  # shortcut edge is fine
    ],
)
def test_acyclic_edges_allowed(edges: list[tuple[str, str]], new: tuple[str, str]) -> None:
    check_new_edge(edges, *new)


def test_find_path_handles_large_graphs_iteratively() -> None:
    chain = {i: {i + 1} for i in range(5000)}
    path = find_path(chain, 0, 5000)
    assert path is not None and len(path) == 5001


# --- framework catalog (ADR-009) -----------------------------------------------------------


def test_catalog_has_unique_references() -> None:
    keys = [(f, ref) for f, _, ref, _ in CATALOG_V1]
    assert len(keys) == len(set(keys))


def test_iso_annex_a_has_all_93_controls_by_id_only() -> None:
    iso = [ref for f, _, ref, _ in CATALOG_V1 if f == ISO]
    expected = (
        [f"A.5.{i}" for i in range(1, 38)]
        + [f"A.6.{i}" for i in range(1, 9)]
        + [f"A.7.{i}" for i in range(1, 15)]
        + [f"A.8.{i}" for i in range(1, 35)]
    )
    assert iso == expected
    assert {v for f, v, _, _ in CATALOG_V1 if f == ISO} == {"2022"}


def test_every_label_is_short_our_own_wording() -> None:
    # Labels are short paraphrases (a guard against pasting standard text).
    for framework, _, ref, label in CATALOG_V1:
        assert 3 <= len(label) < 80, (framework, ref)
        assert "\n" not in label and not label.endswith(".")


def test_nist_identifiers_are_well_formed() -> None:
    pattern = re.compile(r"^(GV|ID|PR|DE|RS|RC)(\.[A-Z]{2}(-\d{2})?)?$")
    nist = [ref for f, _, ref, _ in CATALOG_V1 if f == NIST]
    assert nist and all(pattern.match(ref) for ref in nist)
    assert {v for f, v, _, _ in CATALOG_V1 if f == NIST} == {"2.0"}
    assert {ref for ref in nist if "." not in ref} == {"GV", "ID", "PR", "DE", "RS", "RC"}
    for ref in nist:  # every subcategory has its category, every category its function
        if "-" in ref:
            assert ref.split("-")[0] in nist
        if "." in ref:
            assert ref.split(".")[0] in nist
