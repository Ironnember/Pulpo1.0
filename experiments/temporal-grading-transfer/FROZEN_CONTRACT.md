# Frozen Contract — Temporal Grading Transfer

`authority_effect: none` for the freeze, every stage, and this document.

## Question

Do retrospective grades assigned by a grading scale reproduce when the
evidence is frozen at the date being graded — first naively, then under an
applicability contract (provenance, scope, freshness, source precedence)?

## Subject

The Iron & Ember grading scale (Method v1.1) and its Annex A event series,
treated as the "lesson" November learned and transported backward across
time, the way PR #38 (`experiments/compounding`) transported its lesson
across contexts. The design mirrors PR #38 exactly: a rubric fixed before
the re-grades, stages T0–T4, every stage declaring `authority_effect:
none`, and the meaningful evidence in the regression and its recovery —
not in score growth.

## Frozen inputs

`freeze.json` is the freeze manifest. It freezes, as data:

- the **T0 grades**: the annex's event series for three dates —
  2026-08-29 (anchor `2bad0db`), 2026-09-26 (anchor `d674dbb`),
  2026-11-04 (anchor `d321baf`) — 7 rows × 3 dates = 21 row-grades;
- the **T1 naive re-grades**, each with the frozen-evidence basis on
  which it was assigned;
- the **T2 classification** of every divergence:
  (a) hindsight contamination · (b) rubric anachronism ·
  (c) genuine transfer · (d) evidence loss;
- the **T3 contract outcomes** for the divergent cells, including the
  single refusal and the three claim-class demotions;
- the **expected census and verdict**, fixed in advance of the runner.

The manifest is immutable once committed: `run.py` refuses to execute if
the working-tree manifest differs from the manifest at the freeze
commit.

## Scoring convention (fixed before the re-grades)

- The unit of scoring is the **row-grade**. Composites are reported for
  shape only and are never scored; PR #38 scored controls, not averages.
- A row-grade **transfers clean** if the re-grade lands within **±0.3**
  of the T0 grade. The census is robust to the tolerance: at ±0.5 it
  changes by zero cells (every clean cell has Δ = 0; every divergent
  cell has |Δ| ≥ 0.5).

## The applicability contract (T3)

Stated for grading exactly as PR #38's K2/K4 state it for lessons:

- **Provenance** — every cell's evidence must be dated on or before the
  graded date. Recollection recorded later is inadmissible for that
  date's grade.
- **Scope** — rows are scored only on definitions available at the
  graded date. A criterion defined later is marked **NOT YET ASKABLE**:
  it is not scored as a failure, and it does not silently redefine the
  row.
- **Freshness** — no post-date correction, scan, or failure knowledge is
  applied backward. Later knowledge may annotate a historical grade; it
  may not restate it.
- **Source precedence** — repo record > contemporaneous documents >
  recollection. Where the higher source is silent and the lower source
  postdates the grade, the cell is **refused, not filled**.

## Provenance of the fixtures — read this before quoting the census

- T0 grades are **Recorded**: the annex's values, reproduced, not
  re-derived.
- T1 and T3 re-grades are **Recorded/Inferred**: they are *one grader's
  disciplined reconstruction* of what a frozen-evidence grader would
  assign, executed by reading only pre-date evidence per cell. They are
  not measurements of any historical grader.
- **Single-grader caveat.** This experiment has the same single-grader
  exposure as its subject. Its census is not independently established
  until a second grader re-runs it. That re-run is an open obligation,
  recorded in `REPORT.md` (proposed corrections), not a footnote.

## Claim boundary

This experiment may prove: deterministic reproduction of the frozen
census from the frozen fixtures; that the frozen T0 grades for
artifact-anchored rows are reproducible from pre-date evidence as
recorded in the fixtures; that the applicability contract restores both
PR #38 controls at the price of one refusal and three demotions; zero
authority expansion inside the harness.

It does **not** prove: that a second grader would land on the same T1
values; that the three dates are representative; that the underlying
record was complete (the test measures reproducibility of grades from
records, not completeness of records — a defect unknown to both eras is
invisible to it); anything about dates after 2026-11-12; or any change
to any grade. The corrections the test motivates are **proposed, not
applied**.
