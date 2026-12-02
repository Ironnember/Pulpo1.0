# Pulpo Temporal Grading Transfer Experiment — 2026-11-28

Status: executable experiment evidence; not production proof

## Question under test

Do retrospective grades assigned by a grading scale reproduce when the
evidence is frozen at the date being graded — first naively, then under
an applicability contract (provenance, scope, freshness, source
precedence)?

## Purpose

PR #38 (`experiments/compounding`) showed that a lesson transported
across contexts loses its negative-transfer and source-precedence
controls unless it travels inside an applicability contract. This
experiment transports a different artifact across a different gap: the
Iron & Ember grading scale (Method v1.1) and its Annex A event series —
the "lesson" November learned about June–November — sent *backward
across time* and re-applied at three historical dates with the evidence
frozen at each date. The meaningful evidence is not score growth; it is
the regression (T1/T2) and its recovery (T3), exactly as in PR #38.

Every stage declares `authority_effect: none`. This experiment grades a
method. It changes no grade.

## Frozen inputs

`freeze.json` (frozen 2026-11-28; see `FROZEN_CONTRACT.md`) freezes the
T0 grades (the annex's values, reproduced — **Recorded**), the T1 naive
re-grades with their frozen-evidence bases, the T2 classification of
every divergence, the T3 contract outcomes, and the expected census —
all fixed in advance of the runner. The runner refuses to execute if
the manifest differs from its freeze-commit copy.

**Provenance, stated plainly:** the T1/T3 re-grades are
**Recorded/Inferred** — one grader's disciplined reconstruction of what
a frozen-evidence grader would assign, executed by reading only
pre-date evidence per cell. They are not measurements of any historical
grader. This experiment has the same single-grader exposure as its
subject; an independent re-run by a second grader remains owed (see
Proposed corrections, item 5).

## Scoring convention

The unit of scoring is the **row-grade**: 7 rows (Kernel, Evidence,
Security, Differentiation, Deployability, Commercial, Team) × 3 dates =
**21 row-grades**. A row-grade transfers clean if the re-grade lands
within **±0.3** of T0. Composites are reported for shape only and are
never scored — PR #38 scored controls, not averages, and the T1 result
below is the reason: naive transfer's composite error is small
(−0.3, −0.3, −0.2) while its cell error is large (5 of 21 cells, up to
2.0 points, in both directions). The census is insensitive to the
tolerance in one precise sense: no cell falls strictly between the
±0.3 and ±0.5 bounds, so the only cells whose status changes at the
looser bound are the two sitting exactly on it (|Δ| = 0.5), which
transfer clean at ±0.5 under the inclusive rule — 18 of 21. (This
sentence corrects the frozen robustness wording; see "Corrections
recorded by the PR #429 fix pass", item 1.)

## Results

### T0 — Baseline (the transfer target; hindsight-informed by construction)

| Date (anchor) | Kernel | Evidence | Security | Differentiation | Deployability | Commercial | Team | Composite |
|---|---|---|---|---|---|---|---|---|
| Aug 29, 2026 (`2bad0db`) | 4.5 | 5.0 | 3.0 | 5.0 | 1.5 | 1.0 | 2.5 | ~3.2 |
| Sep 26, 2026 (`d674dbb`) | 6.5 | 7.0 | 3.5 | 6.0 | 2.5 | 1.5 | 3.0 | ~4.3 |
| Nov 4, 2026 (`d321baf`) | 7.5 | 8.5 | 4.5 | 7.0 | 3.0 | 2.0 | 3.5 | ~5.1 |

T0 is not claimed to be correct. The question is whether these grades
are reproducible from inside the dates they describe.

### T1 — Naive transfer (rubric as written, evidence frozen)

| Date | Divergent cells (T0 → T1) | Composite |
|---|---|---|
| Aug 29 | Kernel 4.5 → **5.0**; Differentiation 5.0 → **3.0**; Team 2.5 → **2.0** | ~2.9 |
| Sep 26 | Differentiation 6.0 → **4.0** | ~4.0 |
| Nov 4 | Differentiation 7.0 → **5.5** | ~4.9 |

**Naive transfer: 16 of 21 row-grades reproduce.** It distorts in both
directions and nets negative — while *overstating* one cell (Kernel,
Aug 29: the frozen record presents a nominally complete mechanism set
with no failure yet known to anyone). A composite-only check would
have reported "close enough" and missed every failure below. (Full
per-cell frozen-evidence bases are frozen in `freeze.json`.)

### T2 — Regression hunt (every divergence classified)

| Cell | Δ | Class | Finding (condensed) |
|---|---|---|---|
| Differentiation — Aug 29 | −2.0 | (a) hindsight contamination | T0's rationale asserts a field fact no Aug 29 evidence could support; November's scans were lent backward. PR #38's negative transfer, in grading form. |
| Kernel — Aug 29 | +0.5 | (a) hindsight contamination | T0's restraint was selected by November's knowledge of which partialities were load-bearing; the facts were contemporaneous, the selection was not. |
| Differentiation — Sep 26 | −2.0 | (b) rubric anachronism | T0 graded the period meaning (proof-record depth); v1.1 redefined the row as scan-checked after the fact. |
| Differentiation — Nov 4 | −1.5 | (b) rubric anachronism | Same redefinition; genuine external engagement is undervalued by the scan-definition. |
| Team — Aug 29 | −0.5 | (d) evidence loss | The supporting fact was never recorded contemporaneously; it enters the record 2026-11-27 as recollection. Not reproducible in principle. |
| All other 16 cells | 0 | (c) genuine transfer | T1 reproduces T0 from frozen evidence alone. |

**Census: (c) 16 · (a) 2 · (b) 2 · (d) 1.** Both controls PR #38's T2
lost are lost here too: **negative-transfer** (class a, 2 cells) and
**source-precedence** (a November recollection outranks the August repo
record; a November definition outranks the period's own — 3 cells).
**Differentiation never transfers naively (0 of 3)** — the only row
whose defining evidence lives outside the graded system's record and
after the graded dates. Evidence transfers 3/3 *because its discipline
was genuinely contemporaneous* (claim classification was established
Aug 26, PR #16 — a suspected anachronism the frozen record refuted;
the correction is recorded, not silently absorbed).

### T3 — With the applicability contract

The contract (provenance · scope · freshness · source precedence; full
text in `FROZEN_CONTRACT.md`) re-run over the five divergent cells:

| Cell | Result |
|---|---|
| Differentiation — Aug 29 | **5.0 — transfers, demoted.** Scan-definition is NOT YET ASKABLE; scored under the period definition, claim class demoted to *self-assessed, scan pending*. |
| Differentiation — Sep 26 | **6.0 — transfers, demoted.** Same. |
| Differentiation — Nov 4 | **7.0 — transfers, demoted.** Same. |
| Kernel — Aug 29 | **4.5 — transfers.** The contract grader reads the frozen code, not the period's summary; the partialities T0 priced are all in the frozen record at commit level. |
| Team — Aug 29 | **REFUSED — EVIDENCE ABSENT.** The only evidence postdates the grade by three months and is the lowest-precedence source. The contract does not recover this number; it refuses to issue it. |

**Contract census: 20 of 20 gradable row-grades transfer clean; 1
refused; 3 recovered only at a demoted claim class.** The PR #38 shape
reproduces exactly: naive transfer loses both controls (16/21); the
contract restores them — at the honest price of one refusal and three
demotions. The contract does not make the past gradeable in full; it
makes the gradeable part sound and the rest labelled.

### T4 — Verdict

*The grading scale is a time-invariant instrument only inside its
applicability contract — provenance-frozen, period-scoped,
precedence-ordered — and a present-tense narrative outside it, with
Differentiation the row that proves the rule by failing at every date.*

The scale's artifact-anchored rows are time-invariant in practice;
its judgment-anchored rows are not. Transported without the contract,
the scale is a present-tense narrative wearing a rubric — its most
confident retrospective cells are precisely the ones borrowing from
the future.

## Adversarial verification

`verify.py` independently recomputes the census from the raw frozen
cells (it does not consult the runner) and cross-checks the runner's
output against its own recomputation. It asserts: the exact 7×3 cell
grid; classification consistent with the frozen deltas; census
a=2/b=2/c=16/d=1 and naive clean 16/21; tolerance robustness (no cell
strictly between the ±0.3 and ±0.5 bounds, and exactly the two
|Δ| = 0.5 boundary cells changing status at the looser bound);
exactly one refusal, carrying no
grade; exactly three demotions, all Differentiation; every non-refused
contract grade equal to its T0 grade; frozen composites matching the
row means; and `authority_effect: none` in the freeze and every stage.
The test suite additionally rejects fixture mutations: a flipped
divergence class, an authority expansion, an inflated contract grade,
and a grade attached to the refused cell.

## What this proves

Verified within the experiment harness:

- the frozen census reproduces deterministically from the frozen
  fixtures, by two independent code paths (runner and verifier);
- the frozen T0 grades for artifact-anchored rows are reproducible
  from pre-date evidence *as recorded in the fixtures*;
- the applicability contract restores both PR #38 controls over the
  frozen divergent cells, at the price of one refusal and three
  demotions;
- every anchor commit is a real commit in this repository, bound as an
  ancestor of the freeze base (`f734c97e`), with its exact tree SHA
  recorded in the runner output and its tree required to be readable
  (fix pass, item 2 below);
- authority effect remains `none` in every stage.

## The boundary the evidence does not prove

- **Not** that a second grader would land on the same T1 values. The
  fixtures are one grader's reconstruction; the experiment inherits
  that exposure until an independent re-run.
- **Not** that the three dates are representative (chosen from the
  annex's event points; two are mechanism-dense).
- **Not** that the underlying record was complete. The test measures
  reproducibility of grades from records, not completeness of records:
  the single-use race existed in the code from day one and was unknown
  to *both* eras until Nov 3 — T0 didn't price it, T1 can't find it,
  and both eras' Kernel grades are equally wrong in the same direction
  in that one respect. Stated, not smoothed.
- Nothing about dates after 2026-11-12 (graded contemporaneously;
  outside the time machine's question).
- No grade is changed by this experiment. The corrections below are
  proposed, not applied.

## Proposed corrections (listed, NOT applied)

1. **Method v1.1, §1 (Differentiation definition):** reconcile the
   stated definition with the operative one — the row has two forms,
   *scan-checked* and *depth-graded, self-assessed*, and pre-scan
   values should be labelled by form.
2. **Annex A, Team — Aug 29:** mark the cell **EVIDENCE ABSENT —
   account-only estimate, ungradable under provenance**, retaining 2.5
   as the estimate.
3. **Annex A, Differentiation — Aug 29 / Sep 26 / Nov 4:** annotate
   each cell with its form: depth-graded, self-assessed, scan pending
   until Nov 17.
4. **Method v1.1, new limit statement:** the scale certifies grades
   reproducible from the record; it cannot detect defects unknown to
   both the graded era and the grader.
5. **This experiment itself** should be re-run by a second grader
   before its census is quoted — it is a single-grader reconstruction
   grading a single-grader scale. Proposed: a second human or agent
   grader, or Arthur's Stage 0 rerun machinery once it exists.

## Corrections recorded by the PR #429 fix pass (2026-11-28)

The corrections above are proposed, not applied. The three corrections
below were **applied** — to the runner, the verifier, and this report —
under the Codex review of this PR (three P1 findings), each reproduced
firsthand before it was fixed. `freeze.json` and `FROZEN_CONTRACT.md`
are frozen and are **not** edited; where their wording is superseded,
the correction lives here. Authority effect of every change: none. No
frozen grade, census value at the scored tolerance, or verdict changes.

1. **Tolerance robustness was overstated (Codex P1, `verify.py`).**
   The frozen wording — in `freeze.json` (`scoring.tolerance_robustness`),
   in `FROZEN_CONTRACT.md`, and in this report's original scoring
   paragraph — claimed that at ±0.5 "the census changes by zero cells:
   every clean cell has delta 0 and every divergent cell has
   |delta| >= 0.5". That is true only under an *exclusive* divergence
   predicate at 0.5, while the stated clean rule is inclusive
   (`abs(delta) <= tolerance`, as the runner applies it). Under the
   inclusive rule the two cells with |Δ| exactly 0.5 — Kernel and
   Team, both 2026-08-29 — transfer clean at ±0.5: **18 of 21 clean,
   census a=1/b=2/c=18/d=0**. Reproduced by direct recomputation from
   the frozen cells, and by showing the verifier's assertion passed
   only because its ±0.5 set was built with `>= 0.5`. `verify.py` now
   uses the inclusive predicate throughout and asserts the true
   statement: no cell falls strictly between the bounds, and exactly
   the boundary cells change status. The scored ±0.3 result is
   untouched: 16 of 21, census a=2/b=2/c=16/d=1.
2. **Anchor binding was ancestry-only (Codex P1, `run.py`).** The
   runner checked that each anchor commit is an ancestor of the freeze
   base — a commit-graph fact — but never that the anchor's historical
   state can be reconstructed. Reproduced in a treeless partial clone
   (`--filter=tree:0`, lazy fetch disabled) where
   `git ls-tree 2bad0db…` fails yet the runner still reported
   `all_success_conditions_met: true`, consuming only the grades
   embedded in `freeze.json`. The runner now records each anchor's
   exact tree SHA, requires the tree object to be readable
   (`anchor_trees_reconstructable`), and fails that condition — an
   honest refusal in the result, not a silent pass — when it is not.
   In the same environment the fixed runner reports the condition
   false and all others true.
3. **Freeze-commit reachability (Codex P1, `run.py`) — premise not
   reproduced; residual defect fixed.** The finding stated the freeze
   commit `f9b9f796…` is a sibling, not an ancestor, of the reviewed
   commit `43a74dc…`. Checked against the repository (**Verified** via
   the GitHub API and the local graph): the freeze commit is the
   reviewed head's **direct parent** (`32f40f22…` ← `f9b9f796…` ←
   `f734c97e…`), and no commit `43a74dc…` exists in this repository —
   so a normal fresh clone transfers the freeze object and the runner
   works end-to-end (verified from a fresh clone under this fix pass).
   The residual defect underneath the finding is real, and was
   reproduced: in a depth-1 fetch of the head the freeze object is
   absent and `load_freeze()` died with an unhandled
   `CalledProcessError`. It now refuses cleanly with a `RuntimeError`
   naming the missing object, and the runner reports a
   `freeze_commit_reachable_from_head` success condition, with a
   regression test keeping the freeze commit reachable from HEAD.

## Claim classification

- Anchor commits, dates, and the Aug 26 establishment of claim
  classification (PR #16): **Verified** locally against this
  repository.
- T0 grades: **Recorded** (the annex's values, reproduced).
- T1/T3 re-grades and the (a)/(b) boundary calls: **Recorded/Inferred**
  (one grader's disciplined reconstruction; Differentiation — Aug 29
  carries both (a) and (b) and is classed (a) on its rationale's
  wording).
- The verdict's generalization beyond the three frozen dates:
  **Inferred**.
