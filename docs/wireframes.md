# Wireframes (low fidelity)

These follow the shared [UI/UX guide](ui-ux-guide.md): dark navigation, light surfaces and an amber accent. In addition:

* Status, band, effectiveness and freshness are always shown as text (plus an icon), never by colour alone.
* Timestamps carry a timezone. Due and review dates are dates in the workspace timezone.
* **Observed fact, judgement and recommendation are visually distinct**: a test's observed result, an assessor's conclusion and a remediation hint never share a style.
* **`Not tested` is never rendered like `Effective`**, and expired or stale states say why.
* Framework mappings always carry the indicative-only disclaimer. Demo data is labelled.

## Shell

```
┌────────────────┬───────────────────────────────────────────────────────────────────┐
│ ControlRoom    │ [Menu] ControlRoom / Risks / RSK-004   [Workspace ▾] [Demo data] [Local] │
│                ├───────────────────────────────────────────────────────────────────┤
│ Overview       │  Page title                                        [Primary action]│
│ Risks          │  Subtitle                                                          │
│ Assets         │                                                                    │
│ Controls       │  content…                                                          │
│ Assessments    │                                                                    │
│ Evidence       │                                                                    │
│ Remediation    │                                                                    │
│ Reports        │                                                                    │
│ Settings       │                                                                    │
└────────────────┴───────────────────────────────────────────────────────────────────┘
```

## Overview (M7; M0 shows system status only)

```
 ┌ Top risks (residual) ┐ ┌ Overdue actions ┐ ┌ Controls tested (current) ┐ ┌ Stale evidence ┐ ┌ Acceptances expiring ┐
 │ 3 Critical · 4 High   │ │ 2               │ │ 7 of 12 · 5 not tested    │ │ 3 expired · 2 due │ │ 1 within 30 days   │
 └ links to risk list ───┘ └ links to list ──┘ └ links to controls list ───┘ └ links ───────────┘ └ links ───────────┘
 Every number links to the filtered records it counts. "Controls tested" counts only current concluded assessments.
```

## Risk detail (M2–M6)

```
 RSK-004  Card data exposed through the payments API              Owner: Dana (risk owner)   Review by 2027-03-01
 Scenario · Threat · Vulnerability · Impact                           Treatment: mitigate · Status: open

 ┌ Inherent ──────────────┐   ┌ Residual ───────────────┐
 │ L4 Likely × I4 Major   │   │ L2 Unlikely × I4 Major  │   ⚠ Unsupported reduction: CTL-007 is Not tested
 │ → Critical  (matrix v2)│   │ → High     (matrix v2)  │
 └ rationale …            ┘   └ rationale …             ┘
 Ratings are ordinal judgements on a configured scale, not probabilities.

 Controls        CTL-003 Access reviews ........ Effective (ASM-011, valid until 2027-06-30)
                 CTL-007 API authorization ..... Not tested (never assessed)
 Actions         REM-002 Fix object-level checks · Owner: Sam · Due 2026-12-15 · Overdue
 Acceptances     Requested by Dana → Approved by Lee · expires 2027-05-31 · bound to residual rating #7
 History         2026-11-20 10:04 UTC  Dana  residual L3×I4 → L2×I4 (matrix v2) "Tokenisation deployed …"
```

## Assessment detail (M5)

```
 ASM-011  CTL-003 Access reviews  · Period 2026-01-01 – 2026-06-30 · Assessor: Lee · Concluded 2026-07-05 UTC

 Design ── Effective             rationale …
   Test D1  Procedure …  Expected …  Observed …  Result: Pass
            Evidence EVD-014 v2  sha256 3f9a…  Current (review by 2027-01-31)
 Operating ── Effective, with exceptions   rationale … exception rationale …
   Test O1  Population: 412 joiners (HR export) · Sample: 25, random · Exceptions: 1 (detail …)
            Evidence EVD-015 v1  sha256 a1c2…  Current
 Valid until 2027-06-30
```

## Evidence detail (M4)

```
 EVD-014  Quarterly access review export          Confidentiality: Confidential
 Source: IAM console export (system export) · Owner: Lee · Collected 2026-06-28 · Review by 2027-01-31 · Current

 Versions   v2  review-q2.csv  18 KB  sha256 3f9a…  uploaded 2026-06-28 10:12 UTC by Lee   [Download] [Verify checksum]
            v1  review-q1.csv  17 KB  sha256 77be…  uploaded 2026-03-30 09:40 UTC by Lee
 Verifications  2026-07-05 11:00 UTC  Lee  match
 Used by    ASM-011 test D1 (bound to v2, sha256 3f9a…)
 Checksums support integrity (the bytes have not changed since upload); they do not prove authenticity.
```

## Delete dialog (ADR-007)

```
 ┌ Delete EVD-021? ─────────────────────────────────────────────┐
 │ This permanently deletes 1 version (2 files, 40 KB).          │
 │ Blocking: none.  Bound to test records: 0.                    │
 │ Type EVD-021 to confirm: [            ]                        │
 │                                      [Cancel]  [Delete] (off) │
 └──────────────────────────────────────────────────────────────┘
 The plan expires after 5 minutes. If anything changes, deleting is refused and must be planned again.
```
