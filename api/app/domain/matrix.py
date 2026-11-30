"""The ordinal 5x5 risk matrix (ADR-006). Pure functions, no I/O.

A matrix version has:
* 5 likelihood levels and 5 impact levels, each with a label and a description of what the
  level means in this environment;
* an ordered list of 3-5 bands, lowest first (default Low, Medium, High, Critical);
* `cells[l-1][i-1]`: the band name for likelihood `l` and impact `i`.

Rules: the shape is exact, labels are unique per axis, and a band never decreases as
likelihood or impact rises (monotonicity). There is no multiplied score anywhere: ratings
are ordinal judgements on a configured scale, not probabilities. Ordering uses band rank,
then impact, then likelihood.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

SIZE = 5
MIN_BANDS, MAX_BANDS = 3, 5
ORDINAL_NOTE = "Ratings are ordinal judgements on a configured scale, not probabilities."


class MatrixError(ValueError):
    """The matrix is invalid; the message is safe to show to the user."""


@dataclass(frozen=True)
class Level:
    label: str
    description: str


@dataclass(frozen=True)
class Matrix:
    likelihood: tuple[Level, ...]
    impact: tuple[Level, ...]
    bands: tuple[str, ...]
    cells: tuple[tuple[str, ...], ...]

    def band(self, likelihood: int, impact: int) -> str:
        if not (1 <= likelihood <= SIZE and 1 <= impact <= SIZE):
            raise MatrixError("Likelihood and impact must each be between 1 and 5.")
        return self.cells[likelihood - 1][impact - 1]

    def rank(self, band: str) -> int:
        return self.bands.index(band)


def _levels(raw: Any, axis: str) -> tuple[Level, ...]:
    if not isinstance(raw, list) or len(raw) != SIZE:
        raise MatrixError(f"The {axis} scale must have exactly {SIZE} levels.")
    levels = []
    for item in raw:
        if not isinstance(item, dict):
            raise MatrixError(f"Each {axis} level needs a label and a description.")
        label = str(item.get("label", "")).strip()
        description = str(item.get("description", "")).strip()
        if not 1 <= len(label) <= 40 or not 1 <= len(description) <= 300:
            raise MatrixError(
                f"Each {axis} level needs a label (1-40 characters) and a description "
                "(1-300 characters)."
            )
        levels.append(Level(label, description))
    if len({lv.label.lower() for lv in levels}) != SIZE:
        raise MatrixError(f"The {axis} labels must be unique.")
    return tuple(levels)


def parse(likelihood: Any, impact: Any, bands: Any, cells: Any) -> Matrix:
    """Validate and build a matrix. Raises MatrixError with a user-safe reason."""
    lik, imp = _levels(likelihood, "likelihood"), _levels(impact, "impact")
    if not isinstance(bands, list) or not MIN_BANDS <= len(bands) <= MAX_BANDS:
        raise MatrixError(f"There must be between {MIN_BANDS} and {MAX_BANDS} bands.")
    names = tuple(str(b).strip() for b in bands)
    if any(not 1 <= len(n) <= 20 for n in names):
        raise MatrixError("Band names must be 1-20 characters.")
    if len({n.lower() for n in names}) != len(names):
        raise MatrixError("Band names must be unique.")
    if (
        not isinstance(cells, list)
        or len(cells) != SIZE
        or any(not isinstance(row, list) or len(row) != SIZE for row in cells)
    ):
        raise MatrixError("The matrix must have exactly 5 x 5 cells.")
    grid = tuple(tuple(str(c) for c in row) for row in cells)
    unknown = {c for row in grid for c in row} - set(names)
    if unknown:
        raise MatrixError("Every cell must use one of the defined bands.")
    matrix = Matrix(lik, imp, names, grid)
    for l_index in range(SIZE):
        for i_index in range(SIZE):
            here = matrix.rank(grid[l_index][i_index])
            if l_index + 1 < SIZE and matrix.rank(grid[l_index + 1][i_index]) < here:
                raise MatrixError(
                    "A band cannot decrease as likelihood rises "
                    f"(likelihood {l_index + 1} to {l_index + 2}, impact {i_index + 1})."
                )
            if i_index + 1 < SIZE and matrix.rank(grid[l_index][i_index + 1]) < here:
                raise MatrixError(
                    "A band cannot decrease as impact rises "
                    f"(likelihood {l_index + 1}, impact {i_index + 1} to {i_index + 2})."
                )
    return matrix


def to_json(matrix: Matrix) -> dict[str, Any]:
    return {
        "likelihood_levels": [
            {"label": lv.label, "description": lv.description} for lv in matrix.likelihood
        ],
        "impact_levels": [
            {"label": lv.label, "description": lv.description} for lv in matrix.impact
        ],
        "bands": list(matrix.bands),
        "cells": [list(row) for row in matrix.cells],
    }


def sort_key(matrix: Matrix, likelihood: int, impact: int) -> tuple[int, int, int]:
    """Higher first when sorted descending: band rank, then impact, then likelihood."""
    return (matrix.rank(matrix.band(likelihood, impact)), impact, likelihood)


ReductionState = Literal["no_reduction", "supported", "unsupported", "unknown"]
# From M5: a linked control's *current* derived effectiveness (ADR-005). "unknown" remains
# for a state that cannot be judged; it never counts as effective.
ControlState = Literal["effective", "not_effective", "not_tested", "unknown"]


def reduction_support(
    inherent_rank: int | None,
    residual_rank: int | None,
    controls: list[ControlState],
) -> tuple[ReductionState, str]:
    """Is a residual band below the inherent band supported by effective controls?

    Ranks are positions in the band order (0 = lowest), taken from the stored bands.
    * no reduction (or a rating missing): nothing to support;
    * no linked controls, or any linked control not effective or not currently tested:
      unsupported (a not-tested control never supports a reduction);
    * any linked control whose effectiveness is unknown: unknown;
    * every linked control effective: supported.
    The rating itself is always allowed: it is a judgement. This only labels it.
    """
    if inherent_rank is None or residual_rank is None:
        return "no_reduction", "Both inherent and residual ratings are needed."
    if residual_rank >= inherent_rank:
        return "no_reduction", "The residual band is not lower than the inherent band."
    if not controls:
        return "unsupported", "The residual band is lower, but no control is linked."
    if any(c == "not_effective" for c in controls):
        return "unsupported", "The residual band is lower, but a linked control is not effective."
    if any(c == "not_tested" for c in controls):
        return (
            "unsupported",
            "The residual band is lower, but a linked control has no current tested effectiveness.",
        )
    if any(c == "unknown" for c in controls):
        return "unknown", "The residual band is lower; linked control effectiveness is unknown."
    return "supported", "The residual band is lower and every linked control is effective."


DEFAULT_MATRIX_V1: dict[str, Any] = {
    "likelihood_levels": [
        {"label": "Rare", "description": "Not expected in the next 5 years in this environment."},
        {"label": "Unlikely", "description": "Could occur within 5 years; no recent history."},
        {"label": "Possible", "description": "Could occur within 2 years; has happened elsewhere."},
        {"label": "Likely", "description": "Expected to occur within a year in this environment."},
        {"label": "Almost certain", "description": "Expected within months, or already occurring."},
    ],
    "impact_levels": [
        {
            "label": "Negligible",
            "description": "No customer effect; absorbed in normal operations.",
        },
        {
            "label": "Minor",
            "description": "Limited, short disruption or exposure of internal data.",
        },
        {
            "label": "Moderate",
            "description": "Customer-visible disruption or limited personal data.",
        },
        {"label": "Major", "description": "Extended outage, significant personal data or fines."},
        {
            "label": "Severe",
            "description": "Business-threatening loss, mass data breach or outage.",
        },
    ],
    "bands": ["Low", "Medium", "High", "Critical"],
    "cells": [
        ["Low", "Low", "Low", "Medium", "Medium"],
        ["Low", "Low", "Medium", "Medium", "High"],
        ["Low", "Medium", "Medium", "High", "High"],
        ["Medium", "Medium", "High", "High", "Critical"],
        ["Medium", "High", "High", "Critical", "Critical"],
    ],
}
