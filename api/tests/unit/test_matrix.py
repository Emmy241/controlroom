"""The ordinal risk matrix (ADR-006): validation, band lookup, ordering and the
unsupported-reduction rule. Pure domain, no database."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from app.domain.matrix import (
    DEFAULT_MATRIX_V1,
    ORDINAL_NOTE,
    MatrixError,
    parse,
    reduction_support,
    sort_key,
)


def _parse(d: dict[str, Any]) -> Any:
    return parse(d["likelihood_levels"], d["impact_levels"], d["bands"], d["cells"])


def _variant(**changes: Any) -> dict[str, Any]:
    d = copy.deepcopy(DEFAULT_MATRIX_V1)
    d.update(changes)
    return d


def test_default_matrix_is_valid_and_monotonic() -> None:
    m = _parse(DEFAULT_MATRIX_V1)
    assert m.bands == ("Low", "Medium", "High", "Critical")
    assert m.band(1, 1) == "Low" and m.band(5, 5) == "Critical"
    assert m.band(4, 3) == "High"


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"likelihood_levels": DEFAULT_MATRIX_V1["likelihood_levels"][:4]}, "exactly 5 levels"),
        (
            {
                "impact_levels": [
                    *DEFAULT_MATRIX_V1["impact_levels"],
                    {"label": "X", "description": "y"},
                ]
            },
            "exactly 5",
        ),
        ({"cells": DEFAULT_MATRIX_V1["cells"][:4]}, "5 x 5"),
        ({"cells": [row[:4] for row in DEFAULT_MATRIX_V1["cells"]]}, "5 x 5"),
        ({"bands": ["Low", "High"]}, "between 3 and 5"),
        ({"bands": ["Low", "Medium", "High", "Critical", "Extreme", "Beyond"]}, "between 3 and 5"),
        ({"bands": ["Low", "low", "High", "Critical"]}, "unique"),
        ({"bands": ["Low", "Medium", "Severe", "Critical"]}, "defined bands"),
    ],
)
def test_wrong_shape_or_bands_rejected(changes: dict[str, Any], reason: str) -> None:
    with pytest.raises(MatrixError, match=reason):
        _parse(_variant(**changes))


def test_duplicate_level_labels_rejected() -> None:
    levels = copy.deepcopy(DEFAULT_MATRIX_V1["likelihood_levels"])
    levels[4]["label"] = "rare"  # case-insensitive duplicate of "Rare"
    with pytest.raises(MatrixError, match="likelihood labels must be unique"):
        _parse(_variant(likelihood_levels=levels))


def test_levels_need_label_and_description() -> None:
    levels = copy.deepcopy(DEFAULT_MATRIX_V1["impact_levels"])
    levels[2]["description"] = "  "
    with pytest.raises(MatrixError, match="description"):
        _parse(_variant(impact_levels=levels))


def test_band_decreasing_with_likelihood_rejected() -> None:
    cells = copy.deepcopy(DEFAULT_MATRIX_V1["cells"])
    cells[4][4] = "Low"  # L5 x I5 lower than L4 x I5
    with pytest.raises(MatrixError, match="cannot decrease"):
        _parse(_variant(cells=cells))


def test_band_decreasing_with_impact_rejected() -> None:
    cells = copy.deepcopy(DEFAULT_MATRIX_V1["cells"])
    cells[4][1] = "Critical"  # L5 x I2 Critical but L5 x I3 High
    with pytest.raises(MatrixError, match="as impact rises"):
        _parse(_variant(cells=cells))


def test_a_custom_three_band_matrix_is_accepted() -> None:
    cells = [
        ["Low"] * 5,
        ["Low"] * 4 + ["Medium"],
        ["Low", "Medium", "Medium", "Medium", "High"],
        ["Medium"] * 4 + ["High"],
        ["Medium", "High", "High", "High", "High"],
    ]
    m = _parse(_variant(bands=["Low", "Medium", "High"], cells=cells))
    assert m.band(5, 5) == "High"


def test_band_lookup_bounds() -> None:
    m = _parse(DEFAULT_MATRIX_V1)
    for bad in ((0, 1), (6, 1), (1, 0), (1, 6)):
        with pytest.raises(MatrixError):
            m.band(*bad)


def test_ordering_is_band_then_impact_then_likelihood_never_a_product() -> None:
    m = _parse(DEFAULT_MATRIX_V1)
    # L5 x I2 and L2 x I5 are both High; impact breaks the tie, not L x I (both 10).
    assert sort_key(m, 2, 5) > sort_key(m, 5, 2)
    assert sort_key(m, 2, 5) == (m.rank("High"), 5, 2)
    ranked = sorted(
        ((lk, im) for lk in range(1, 6) for im in range(1, 6)), key=lambda p: sort_key(m, *p)
    )
    assert ranked[-1] == (5, 5) and ranked[0] == (1, 1)


@pytest.mark.parametrize(
    ("inherent", "residual", "controls", "state"),
    [
        (None, 1, [], "no_reduction"),
        (2, None, [], "no_reduction"),
        (2, 2, [], "no_reduction"),
        (1, 3, ["effective"], "no_reduction"),  # residual above inherent: nothing to support
        (3, 1, [], "unsupported"),  # a reduction with no control linked
        (3, 1, ["effective", "not_effective"], "unsupported"),
        (3, 1, ["effective", "unknown"], "unknown"),
        (3, 1, ["effective", "not_tested"], "unsupported"),  # not tested never supports
        (3, 1, ["not_tested", "unknown"], "unsupported"),
        (3, 1, ["unknown"], "unknown"),
        (3, 1, ["effective", "effective"], "supported"),
    ],
)
def test_reduction_support_rule_table(
    inherent: int | None, residual: int | None, controls: list[Any], state: str
) -> None:
    assert reduction_support(inherent, residual, controls)[0] == state


def test_ordinal_note_wording() -> None:
    assert (
        ORDINAL_NOTE == "Ratings are ordinal judgements on a configured scale, not probabilities."
    )
