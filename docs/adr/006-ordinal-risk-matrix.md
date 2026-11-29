# ADR-006: An ordinal, versioned 5×5 risk matrix with no multiplied score

Status: Accepted (M0), implemented in M3 (2026-11-30). Two implementation choices: the active version is a pointer on the workspace (`workspaces.active_matrix_version_id`), so versions are fully immutable and activation never edits one; and a risk's current rating of each kind is simply its latest append-only rating, with no mutable "current" column that could disagree with history.

## Context

Risk registers often multiply likelihood by impact into a "score" (4 × 3 = 12). That number looks precise but isn't: the scales are ordinal labels, so 12 is not "twice as risky" as 6, and it is often read as a probability. The SPEC requires that a numeric score is never represented as objective probability, and that every rating keeps its rationale and history.

## Decision

* **A matrix version** belongs to a workspace. It has:
  * 5 likelihood and 5 impact levels, each with a label and a description of what it means in this environment;
  * an ordered list of 3–5 bands (default Low, Medium, High, Critical);
  * a 5×5 cell→band mapping.
* **Versions are immutable** (enforced by a database trigger). Changing the matrix creates version *n+1* and activates it. Existing ratings keep the version they were made on, and the UI shows "rated on matrix v1".
* **Monotonicity:** a band never decreases as likelihood or impact rises. A matrix that breaks this is rejected.
* **A rating** is one of two kinds, `inherent` or `residual`. It records:
  * the likelihood and impact levels, and the band they map to;
  * a required rationale of at least 20 characters;
  * the matrix version, the actor and the time.

  Ratings are **append-only**. The risk points at its current inherent and current residual rating.
* **No multiplied score anywhere.** The UI and reports show `Likelihood 4 (Likely) × Impact 3 (Moderate) → High`, and sort by band rank, then impact, then likelihood. A visible note says that ratings are ordinal judgements on a configured scale, not probabilities. A test asserts that no API response or report contains an L×I score.
* **Unsupported reductions are flagged.** If the residual band is lower than the inherent band while a linked control is not currently effective, the risk shows an "Unsupported reduction" warning. The rating is still allowed, because it is a judgement.

## Consequences

* Ratings are comparable within a matrix version. After a matrix change, the risk register can filter for "re-rate needed".
* Users cannot sort by a fine-grained number. Ties within a band are ordered by impact, then likelihood, which is the honest ordering of ordinal data.
