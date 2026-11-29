# ADR-009: Framework reference catalog and licensing

Status: Accepted (M0, implemented in M2). Date: 2026-11-29.

## Context

Controls are mapped to NIST CSF 2.0 and ISO/IEC 27001:2022 Annex A references. The two have different terms:

* NIST CSF 2.0 is a work of the US government, and its function, category and subcategory identifiers and names may be reproduced.
* ISO/IEC 27001:2022 is copyrighted. Its control titles and text may not be redistributed.

Separately, a mapping between an internal control and a framework reference is a judgement. It is not evidence that the framework requirement is met.

## Decision

* **The catalog is global, seeded and read-only.** The runtime database role has `SELECT` only on it.
  * **NIST CSF 2.0:** identifiers (for example `PR.AA-05`) with their short official names.
  * **ISO/IEC 27001:2022 Annex A:** identifiers `A.5.1` to `A.8.34` with **our own short paraphrased labels**, never ISO text. A test checks every label stays under 80 characters, a guard against pasted text.
* **A mapping** is `(control, framework reference, rationale)`.
* **Every view of a mapping carries the fixed disclaimer:** "Indicative mapping for orientation. Not a certification, audit opinion or statement of compliance."
* **There is no "% compliant" metric anywhere.** A test checks that UI copy and report templates contain none of "compliant", "certified" or "guaranteed" as claims.

## Consequences

* Users who need the ISO wording must use their own licensed copy of the standard.
* Mappings help orientation and reporting without implying assurance the tool cannot give.
