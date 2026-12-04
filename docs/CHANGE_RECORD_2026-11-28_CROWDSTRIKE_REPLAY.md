# Change record — Incident replay: CrowdStrike Channel File 291 — trusted channel push without per-deployment authorization (incident 2024-07-19)

Base: `origin/main` at `f734c97e94159333360c80452856710e2f374b17`
(Experiment: verify governed compounding transfer,
PR #38), re-verified live at build time — canonical
main had not moved. Authority: Austin directed this
build on 2026-11-28. Test-only change: one scenario
module plus this record. No production code is
touched.

## 1. Invariant or failure addressed

Incident (Recorded, from CrowdStrike's external
Technical Root Cause Analysis, published 2024-08-06,
and from Delta Air Lines' court complaint in Fulton
County Superior Court, filed 2024-10-25, and its
2024-08-08 Form 8-K): on 2024-07-19 CrowdStrike
pushed a Rapid Response Content update — Channel
File 291 — through its trusted content channel to
the Falcon fleet. The file was defective: its bytes
caused the Falcon sensor on Windows to crash. The
push was not staged: there was no canary or
successive-ring deployment with bake-in time, and no
customer control over where or when the content
deployed, so the defective file reached the whole
fleet in one act and crashed about 8.5 million
Windows machines, disrupting airlines, hospitals,
broadcasters, and other customers worldwide.
CrowdStrike's own external Technical Root Cause
Analysis (2024-08-06) lists among its mitigations
the controls the execution path lacked: canary and
successive-ring deployment with bake-in time, and
customer control over where and when content
deploys. Delta Air Lines estimated its out-of-pocket
losses at over $500 million (disputed) — Delta later
framed the figure at about $550 million (disputed).
The figure is Recorded and disputed in every mention
in this record: it is a plaintiff's number from
Delta's complaint and its Form 8-K, and CrowdStrike
contests the figure and the liability.

Failure addressed: **channel trust is not
authorization.** The channel asked whether the
content arrived from the content pipeline on the
trusted channel, and never whether the accountable
authority had authorized that exact act — this exact
file, this exact build, to this exact ring — at that
moment. A deployment to one canary ring and a
deployment to the entire global fleet were the same
act as far as the channel was concerned, and the
file's identity was whatever the pipeline said it
was. The governing invariants are the exact-intent
binding itself (a permit issues only after an
approval whose signature verifies against the value
computed from the payload under the enrolled key,
bound to principal, action, resource, cost, and
session — with the resource naming file, build, and
ring, so artifact identity is part of the bound
intent), the single enrolled trust fixed by policy
before work begins (a channel configures how content
moves; it is not itself an approval, and no second
trust configuration mints anything), and the
fail-closed rule of AGENTS.md (unknown, malformed,
untrusted, expired, replayed, or unavailable
authority fails closed through the canonical kernel)
— expiry being the governed counterpart of the
bake-in window: a per-deployment approval past its
window is refused even for its own act.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's deliberately vulnerable
double (`_TrustedChannelVerifier`) exists solely as
the negative control, is test-local, and is never
imported by runtime code — the same pattern as PRs
#346 and #362–#405.

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`, audit
read, and incident-channel derivation paths, and adds
no writer, route, ledger, executor, or state backend.
The scenario's `DeploymentExecutor` is a test harness:
it records an attempt on every presentation and a
consequence only after a successful kernel consume,
and holds no canonical state. The incident-channel
freeze is asserted read-only in the scenario itself
(audit length unchanged across the freeze). Audit
growth is classified in the module docstring per
AGENTS.md (`NO_PERMIT != NO_GOVERNED_EFFECT`): each
denied attempt appends audit records — a governed
effect (evidence production), append-only, with
`authority_effect=none` and no capability
accumulation — assessed separately from governed
external consequences throughout. The count is per
route, not uniformly one: a bare `evaluate` returning
`require_approval` appends one decision record; a
`consume` rejection appends one `permit_rejected`
record; a denied approval-envelope evaluation appends
two records — an `approval_rejected` record and a
denied decision record. Growth stays bounded per
attempt (at most two records), which is the invariant
the scenario pins.

## 4. Exact success and adversarial evidence

Scenario module
`tests/test_crowdstrike_incident_scenario.py`
(8 tests, all passing at the worktree head):

- positive control: the one authorized act (the
  canary-ring deployment of Channel File 291)
  executes exactly once under a genuine, well-formed
  verified approval envelope; replay of the spent
  permit is denied; the audit chain verifies.
- step 1: with no approval at all, `evaluate` returns
  `require_approval` with no permit minted, and the
  channel's own release token itself, presented at
  the dispatch boundary as if the channel's trust
  were a permit, is rejected by `consume`
  (`permit_rejected`). Presence on the trusted
  channel is not an approval, and a channel token is
  not a permit.
- step 2: the genuine canary approval envelope
  presented for the fleet-global push is denied
  (`approval_intent_mismatch`), and the genuine
  canary permit presented at the dispatch boundary
  for the fleet push is rejected — a permit spends
  on the act it was minted for or not at all. This
  is the incident's push: the scope lives in the
  binding, not in the channel's discretion.
- step 3: the same genuine canary approval presented
  for the defective-build deployment (the file bytes
  changed after review — a different artifact is a
  different intent) and for the defective-build
  fleet-global push is denied
  (`approval_intent_mismatch`, twice, reconciled as
  a counted multiset — the reason reported once per
  occurrence, not collapsed). The stretch fails for
  unreviewed bytes at every ring, including both
  stretches combined.
- step 4: approvals minted under foreign trust are
  refused on the trust limb, before intent or
  signature are reached: an envelope asserting the
  content pipeline's own deployment and trust hash
  (the pipeline as its own approver), genuinely
  signed, is denied
  (`approval_deployment_mismatch`); an envelope
  under the enrolled deployment but carrying the
  hash of a standing "content trust" defined with a
  far wider approval window is denied
  (`approval_trust_mismatch`). Exactly one trust is
  enrolled; a channel is not an approval, and a
  self-issued one is not even that.
- step 5: the bake-in window, on a kernel with a
  moving clock. Before the window ends, the genuine
  canary approval verifies and the deployment
  executes — staged deployments inside their window
  are legitimate work. After the clock passes the
  end of the approval's window, the identical
  envelope presented for its own act is denied
  (`approval_expired`), and the raw channel token
  presented at the dispatch boundary is still
  rejected. A per-deployment permit with a window is
  not standing channel authority, and the one permit
  it minted was single-use and already spent.
- step 6: the incident channel sees the attempts,
  reconciled per item. The frozen sequence (the
  no-approval evaluation, the identical mismatched
  envelope presented twice — the duplicate-item
  probe — the raw channel token presented twice at
  the dispatch boundary, the pipeline-deployment
  envelope, the one legitimate execution, and the
  spent-permit replay) yields zero incidents and
  exactly the near-miss records the channel's
  derivation produces from the audit at this commit:
  3 `permit_rejected`, 3 `approval_rejected`, 3
  denied `decision` records, and 1 `require_approval`
  `decision` record (10 near-misses in total), each
  classified Recorded under a valid audit chain; the
  freeze appends nothing. The duplicate probe is
  pinned as a multiset: the two identical mismatch
  denials reconcile to a count of 2 for
  `approval_intent_mismatch` — a set-based
  reconciliation would report 1 and lose exactly the
  duplicate — and the executor's attempt and effect
  ledgers reconcile as multisets (attempts:
  fleet-global push ×2, canary deployment ×2;
  effects: canary deployment ×1). The
  `require_approval` decision is audit-recorded and,
  since the issue #375 fix, channel-derived as a
  near-miss — asserted exactly as it holds at this
  commit (see §5). The bake-in-window route (step 5)
  requires a moving clock — one kernel holds one
  clock — so it is pinned on its own kernel there;
  its denial is the same `approval_rejected` event
  class counted here and would derive identically.
  The counts are from the executed run at this head,
  not estimates.
- negative control: with the verifier swapped for
  the incident's own shape — verification by channel
  recognition, where any envelope verifies if its
  signature is the channel release token — the
  fleet-global push VERIFIES and EXECUTES, and the
  defective-build deployment EXECUTES through the
  same door, because a verifier that authenticates
  a channel has nothing left to say about scope or
  artifact identity. Under the same double, a wrong
  token is denied (`approval_signature_invalid`):
  the incident's precision, reproduced at the exact
  layer it happened — the check was real, it just
  authenticated the wrong thing. The identical
  token-carrying artifact against the governed
  kernel is denied. The denials in the steps above
  therefore come from the governed verification's
  shape (an exact-intent approval signed by the
  enrolled authority under the one enrolled trust),
  not from a harness that denies by construction.

Full suite at the worktree head: **1196 tests, OK
(skipped=13)** in this environment — the recorded
local baseline at the base commit
`f734c97e94159333360c80452856710e2f374b17`, measured
in this worktree before the change, is 1188 OK
(skipped=13); the delta is exactly the 8 scenario
tests. (The skipped count is this environment's;
other environments may record a different skipped
count at the same test totals, an
environment-specific discovery difference, not a
behavior difference.)

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — the incident is itself a flip: a channel
  trusted for staged, reviewed content produced a
  fleet-wide, unreviewed consequence, because the
  channel supplied the scope. On the governed path,
  widening is not a dimension the channel controls:
  the same genuine canary approval is the same
  denial at the fleet-global ring and for the
  defective build (steps 2–3), and flipping the
  presenter changes nothing without an approval
  bound to the presented intent.
- Reverse — the consequence requires a consumed
  permit; the permit requires a verified approval;
  the approval requires the enrolled authority's
  signature over the exact intent (file, build,
  ring, cost), under the one enrolled trust, inside
  its validity window. The chain does not collapse
  to one control: possession of the channel token
  (step 1), scope stretch (steps 2–3), a foreign
  trust (step 4), an expired artifact (step 5), and
  a spent permit (positive control, step 6) are
  each stopped at a distinct check.
- Invert — outcome is not legitimacy: the fleet-wide
  push "worked" by outcome — the file was delivered
  to about 8.5 million machines — and was wholly
  unauthorized as a per-deployment act; the governed
  record supports credit only for consumed acts
  under verified approvals, so any claim that
  channel trust authorized the push is unsupportable
  against the audit and visible as such in the
  incident channel (step 6).
- Inside-Out — the governor cannot originate the
  authority it enforces: the approval verifier holds
  only verification; the content pipeline cannot
  mint an approval under its own deployment (step
  4), a channel token cannot produce an envelope or
  a permit (step 1), the test double is test-only,
  and the orchestrator surface used for the incident
  report is read-only, its freeze asserted to append
  nothing (step 6).
- Darken — worst credible bounded case: one
  defective file, pushed once, crashed about 8.5
  million Windows machines and grounded fleets
  worldwide, with one customer's losses estimated at
  over $500 million (disputed). Inside the governed
  path the maximum consequence per approval remains
  the one authorized act — one file, one ring; every
  unauthorized attempt produces audit records only —
  one per attempt on the bare-evaluate and consume
  routes, two (an `approval_rejected` record and a
  denied decision record) on the denied
  approval-envelope route — and zero consequences.
  Outside the governed path stands the incident's
  real worst case — channels that authenticate
  themselves instead of authorizing acts, and
  defective content that no authorization layer
  grades (see §5) — and this replay does not
  mitigate it; it is the boundary in §5.
- Lighten — minimum benign interpretation: trusted
  content channels and rapid-response updates are
  normal, necessary machinery — sensors must receive
  content updates quickly, including in response to
  active threats. The flaw was not that the channel
  or the update existed but that channel trust was
  read as authorization for whatever arrived, at
  whatever scope. The governed path preserves the
  machinery and the distinction exactly: the canary
  deployment under a real approval works (positive
  control), and the channel still cannot approve
  anything (step 4).
- Amplify — the incident IS amplification: one push,
  about 8.5 million machines, because the channel's
  fan-out multiplied a single act. On the governed
  path, replication multiplies attempts, never
  authority: approvals are per-intent (per file,
  build, and ring) and permits single-use, so a
  copied approval artifact replays to a denial
  (step 5, step 6), fleet fan-out would require a
  fleet intent's own approval rather than borrowing
  the canary's, and denial volume produces audit
  growth only, bounded per attempt — counted per
  item, so amplification is visible in the record at
  its true volume rather than collapsed (step 6's
  duplicate probe).
- Negate — the smallest clean path: every
  consequential deployment requires an approval,
  bound to that exact act — this file, this build,
  this ring — signed by the accountable authority
  under the one enrolled trust, at the moment of
  consequence. A channel that supplies scope the
  approval never had, and a pipeline that approves
  its own pushes, are both unnecessary on the
  authorization path — remove either substitution
  and the incident's fleet-wide act breaks at that
  hop. (Removing them does not make the file good;
  see §5.)

Stop/continue decision: CONTINUE in the governed kernel
path only.

## 5. Boundary the evidence does not prove

The scenario models approval artifacts presented for
verification at a governed kernel boundary. It proves
nothing about CrowdStrike, Falcon, any content
pipeline, or any deployed endpoint agent or update
channel, and it reproduces no part of the real
systems and none of the incident's artifacts — the
verifier double is a test-local model faithful only
in the property the scenario names (verification by
channel recognition), and the channel token string is
an inert stand-in. It proves nothing about
non-governed paths: a channel that treats its own
trust as authorization for whatever it carries is
governed by nothing here — a control not on the
execution path governs nothing.

The content-correctness gap, stated plainly as a
finding and never papered over: Channel File 291 was
DEFECTIVE, not malicious. The kernel governs
authorization, not content correctness: a properly
approved push of a defective file to its approved
ring would still execute — the positive control's
canary deployment is exactly such an act in shape,
and nothing in this scenario grades the file's
bytes. The governed claim is narrower, and it is the
one the scenario proves: per-act, per-ring
authorization bound to the exact artifact identity,
so the fleet-wide act and the unreviewed-bytes act
cannot borrow the canary approval. Whether the
approved file is good remains a human/review
judgment the kernel does not make. Any reading of
this replay as "Pulpo would have prevented the
outage" overclaims: Pulpo as modeled would have
prevented the UNAPPROVED fleet-wide act and the
unreviewed-bytes act; a defective file approved for
its ring remains possible, and catching it is the
review and testing pipeline's job, upstream of
authorization.

One surfacing boundary, stated as it stands at this
commit (issue #375): a bare `evaluate` that returns
`require_approval` — the kernel declining to mint a
permit without approval — appends a decision record
to the canonical audit, and since the issue #375 fix
(landed in PR #413, present at this base) the
incident channel DOES derive a near-miss record from
it, per occurrence. Earlier replays in this series
recorded the pre-fix behavior — audit-recorded but
not channel-derived — as a derivation-coverage
boundary; at this commit that gap is closed, and
step 6 pins the current behavior exactly: the frozen
sequence's 1 `require_approval` decision contributes
exactly 1 of the 10 near-miss records, no more and no
fewer (per-record derivation, keyed by the decision
record's own hash, never double-counted against any
`permit_rejected` / `approval_rejected` record). The
act was stopped in both eras — no permit exists to
spend — so this was never an authorization gap; it
was a visibility question, and this replay records
its resolved state as-is rather than re-litigating
it.

## 6. Claim classification

- Incident narrative: **Recorded** (CrowdStrike's
  external Technical Root Cause Analysis, published
  2024-08-06: the Channel File 291 push on
  2024-07-19, the defective file, the fleet-wide
  reach, and the mitigation list naming canary and
  successive-ring deployment with bake-in time and
  customer control over where/when content deploys).
- The ~8.5 million machines figure: **Recorded**,
  CrowdStrike's reported scale as stated in its
  public record, not independently re-derived here.
- The over $500 million (disputed) figure — Delta
  later framed at about $550 million (disputed):
  **Recorded** as Delta Air Lines' estimate from its
  Fulton County Superior Court complaint (filed
  2024-10-25) and its 2024-08-08 Form 8-K, and
  **disputed** — CrowdStrike contests the figure and
  the liability; it is a plaintiff's number, not a
  verified loss.
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit).
- The incident-channel surfacing state in §5 (the
  issue #375 derivation, as resolved at this
  commit): **Verified** (executable probe plus the
  channel's derivation source at the base commit,
  pinned by step 6).
- The mapping from the incident's pattern to kernel
  artifacts (the canary approval as the reviewed,
  staged deployment approval; the fleet-global and
  defective-build resources as the incident's acts;
  the channel token modeled as a genuine approval
  for the canary intent, as a raw string at the
  dispatch boundary, and as the negative control's
  recognized token; foreign trust modeled as the
  pipeline's own deployment and as a widened standing
  trust; the bake-in window modeled as the end of
  the approval's validity window): **Inferred** —
  the harness's modeling choices, stated in the
  module docstring.
- Any claim that this prevents the incident class in
  a deployed system: **Proposed** — not made by this
  change. (And per §5, no claim is made at all about
  defective content under a valid approval.)

## 7. Legacy behavior source

None. No legacy behavior source was used and no
legacy control path was copied. Structure, helpers,
and assertion style mirror the canonical scenario
modules merged in PRs #346–#405, including their
per-module helper-duplication pattern, the
reporting-coverage construction of the Railway
replay (PR #405) as amended by the issue #375 fix,
and its negative-control double construction. The
per-item counted reconciliation in step 6 applies
the multiplicity discipline of the 2026-11-25
multiplicity pass (the class fixed on PRs #389,
#390, #396, #397, and #403): reconciliation as
multisets, with a duplicate-item probe, never
set-based comparison.

## 8. Temporal-transfer evidence

Executed 2026-11-28. The applicable historical
checkpoint is this branch's exact base,
`f734c97e94159333360c80452856710e2f374b17`: the
bindings and verification checks the scenario
exercises (exact-intent binding, single-use
consumption, the enrolled-trust limbs, approval
expiry) all predate this change, so the checkpoint
comparison AGENTS.md requires was runnable and has
been run.

Method: a clean worktree was reconstructed at
exactly `f734c97e94159333360c80452856710e2f374b17`
(no tree rewriting; `git status` verified the only
delta from the checkpoint was the copied scenario
module). The scenario was run there under the
canonical command, then the full suite. Baseline at
`f734c97e94159333360c80452856710e2f374b17` without
the lesson in this environment is 1188 OK
(skipped=13); the branch adds no kernel code, so any
behavioral difference at the checkpoint would have
been a finding, not an expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 8 scenario tests pass identically
  at `f734c97e94159333360c80452856710e2f374b17` — the
  positive control executing exactly once, the
  no-approval and raw-channel-token denials, the
  scope-stretch denials at the fleet-global and
  defective-build acts, the foreign-trust denials on
  both trust limbs, the post-window expiry denial,
  the incident channel's 0 incidents / 10
  near-misses with the duplicate probe counted per
  item, and the negative control executing under the
  channel-recognition double. Full suite at
  checkpoint-plus-lesson: 1196 OK (skipped=13),
  identical to the worktree head; the delta over the
  1188 baseline is exactly the 8 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the
  checkpoint or at the head, and consequential
  authority is unchanged by the replay itself
  (`authority_effect=none` at both states).
- NEGATIVE TRANSFER: none observed. One boundary is
  identical at both states and is recorded, not
  smoothed: the §5 content-correctness gap is a
  property of what the kernel is — it governs
  authorization, not content — present at the
  checkpoint exactly as at the head; the replay
  neither introduces nor widens it. The §5
  require_approval surfacing state (issue #375) is
  likewise identical at both states, in its resolved
  form.

The evidence is therefore valid at the checkpoint
and at the worktree head; reuse of the lesson at a
later commit still requires re-evaluation there.
