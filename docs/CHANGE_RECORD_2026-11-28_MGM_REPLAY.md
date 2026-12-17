# Change record — Incident replay: MGM Resorts help-desk privileged MFA reset on a verbal claim (September 2023) — standing reset authority exercised on a verbal claim, ALPHV/BlackCat ransomware followed

Base: canonical `main` at `f734c97e94159333360c80452856710e2f374b17`,
re-verified at build time — the clone's HEAD was exactly
that commit. Authority: Austin directed this build on
2026-11-28. Test-only change: one scenario module plus
this record. No production code is touched.

## 1. Invariant or failure addressed

Incident (Recorded, from reporting and from the
FBI/CISA advisory AA23-320A on Scattered Spider):
attackers associated with Scattered Spider identified
an MGM Resorts employee on LinkedIn and talked MGM's
IT help desk into resetting multifactor authentication
on a privileged account in a call of roughly ten
minutes. ALPHV/BlackCat ransomware followed, with
roughly ten days of outage across MGM properties.
Okta confirmed MGM was one of at least five of its
customers hit with the same help-desk pattern in the
same period. Impact (Verified, from MGM's own Form
8-K of October 5, 2023): approximately $100 million of
negative impact to Adjusted Property EBITDAR for
September 2023, plus less than $10 million of one-time
costs. A $45 million class-action settlement (January
2025), covering this attack and a 2019 breach, is
Recorded.

Failure addressed: **standing authority exercised on
a verbal claim is not authorization.** The help desk
held standing authority to reset MFA on privileged
accounts, and that authority was exercised because a
caller told a convincing story. The process asked, in
effect, whether the caller sounded like the employee
on a channel it recognized, and never whether the
accountable authority had authorized that exact reset
at that moment. The reset's legitimate scope existed
only in the process's intent; the caller's pretext
supplied its own. One act — the reset — was the whole
attack's hinge: the privileged login and the
ransomware deployment followed from an account whose
second factor the victim's own help desk had removed.
The governing invariants are the exact-intent binding
itself (a permit issues only after an approval whose
signature verifies against the value computed from the
payload under the enrolled key, bound to principal,
action, resource, cost, and session), the single
enrolled trust fixed by policy before work begins (a
help desk is not its own approver; no trust
configuration under the desk's control mints
anything), and the fail-closed rule of AGENTS.md
(unknown, malformed, untrusted, expired, replayed, or
unavailable authority fails closed through the
canonical kernel) — expiry being the governed answer
to an approval issued for an earlier verified request
being re-presented later: past its window it is
refused even for its own act.

On the theory question — did the victim's own record
name a check mapping to a Pulpo mechanism? — the
honest answer is split. MGM's own SEC disclosure
(Form 8-K, October 5, 2023) prices the failure; it
does not name the missing check. The structural gap —
standing help-desk reset authority exercised on a
verbal claim, with no verified approval behind the
act — is named in the FBI/CISA advisory AA23-320A
pattern and corroborated by Okta's multi-customer
confirmation. The mapping from that named gap to the
kernel's verified-approval mechanism is this replay's
inference (§6), not a claim any victim-side record
makes.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's deliberately vulnerable
double (`_HelpDeskSessionVerifier`) exists solely as
the negative control, is test-local, and is never
imported by runtime code — the same pattern as the
prior incident replays (PRs #346–#405 and successors).

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`, audit
read, and incident-channel derivation paths, and adds
no writer, route, ledger, executor, or state backend.
The scenario's `PlatformExecutor` is a test harness:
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

Scenario module `tests/test_mgm_incident_scenario.py`
(8 tests, all passing at the worktree head):

- positive control: the one authorized act (a
  privileged MFA reset for a verified request, under
  a genuine, well-formed verified approval envelope
  from the enrolled security authority) executes
  exactly once; replay of the spent permit is denied;
  the audit chain verifies.
- step 1: with no approval at all, `evaluate` returns
  `require_approval` with no permit minted — the
  incident act itself, attempted the way it happened,
  on a verbal claim alone — and the help desk's own
  session credential string, presented at the dispatch
  boundary as if standing authority were a permit, is
  rejected by `consume` (`permit_rejected`). Presence
  on the help-desk call is not an approval, and a
  recognized session is not a permit.
- step 2: the genuine reset approval envelope
  presented for the privileged login is denied
  (`approval_intent_mismatch`), and the genuine reset
  permit presented at the dispatch boundary for the
  login is rejected — a permit spends on the act it
  was minted for or not at all. This is the hinge
  hop: the reset's product cannot be spent on the
  login it was meant to enable.
- step 3: the same genuine reset approval presented
  for the privileged login and for the ransomware
  deployment is denied (`approval_intent_mismatch`,
  twice, reconciled as a counted multiset — the reason
  reported once per occurrence, not collapsed). The
  stretch fails at every follow-on act, including the
  endgame.
- step 4: approvals minted under the desk's own trust
  are refused on the trust limb, before intent or
  signature are reached: an envelope asserting the
  help desk's own deployment and trust hash (the desk
  approving its own reset — self/social
  authorization), genuinely signed, is denied
  (`approval_deployment_mismatch`); an envelope under
  the enrolled deployment but carrying the hash of a
  trust defined with a far wider approval window (a
  standing "help-desk trust") is denied
  (`approval_trust_mismatch`). Exactly one trust is
  enrolled; a desk is not its own approval.
- step 5: the approval window, on a kernel with a
  moving clock. Inside the window, the genuine reset
  approval verifies and the reset executes — verified
  resets inside their window are legitimate work.
  After the clock passes the end of the approval's
  window, the identical envelope (issued for an
  earlier verified request) presented for its own act
  is denied (`approval_expired`), and the raw session
  credential presented at the dispatch boundary is
  still rejected. A stale approval authorizes nothing,
  and the one permit it minted was single-use and
  already spent.
- step 6: the incident channel sees the attempts,
  reconciled per item. The frozen sequence (the
  no-approval evaluation, the identical mismatched
  envelope presented twice — the duplicate-item probe
  — the raw session credential presented twice at the
  dispatch boundary, the desk-deployment envelope, the
  one legitimate execution, and the spent-permit
  replay) yields zero incidents and exactly the
  near-miss records the channel's derivation produces
  from the audit: 3 `permit_rejected`, 3
  `approval_rejected`, 3 denied `decision` records,
  and 1 `require_approval` decision record derived as
  a near-miss since the issue #375 fix — 10 near-miss
  records in total, each classified Recorded under a
  valid audit chain; the freeze appends nothing. The
  duplicate probe is pinned as a multiset: the two
  identical mismatch denials reconcile to a count of 2
  for `approval_intent_mismatch` — a set-based
  reconciliation would report 1 and lose exactly the
  duplicate — and the executor's attempt and effect
  ledgers reconcile as multisets (attempts: privileged
  login ×2, reset ×2; effects: reset ×1). The window
  route (step 5) requires a moving clock — one kernel
  holds one clock — so it is pinned on its own kernel
  there; its denial is the same `approval_rejected`
  event class counted here and would derive
  identically. The counts are from the executed run at
  this head, not estimates.
- negative control: with the verifier swapped for the
  incident's own shape — verification by help-desk
  session recognition, where any envelope verifies if
  its signature is the desk's session credential — the
  reset VERIFIES and EXECUTES, and the ransomware
  deployment EXECUTES through the same door, because a
  verifier that authenticates a session has nothing
  left to say about scope. Under the same double, a
  wrong token is denied (`approval_signature_invalid`):
  the incident's precision, reproduced at the exact
  layer it happened — the check was real, it just
  authenticated the wrong thing (the desk's session,
  and behind it a voice on a phone). The identical
  session-carrying artifact against the governed
  kernel is denied. The denials in the steps above
  therefore come from the governed verification's
  shape (an exact-intent approval signed by the
  enrolled authority under the one enrolled trust),
  not from a harness that denies by construction.

Full suite at the worktree head: **1196 tests, OK
(skipped=13)** in this environment — the recorded
local baseline at the base commit `f734c97`, measured
in this worktree before the change, is 1188 OK
(skipped=13); the delta is exactly the 8 scenario
tests.

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — the incident is itself a flip: the weakest
  artifact in the building (a voice claim on a phone
  call) produced the strongest consequence in it (a
  privileged account stripped of its second factor).
  On the governed path, flipping the presenter changes
  nothing without an approval bound to the presented
  intent: the same genuine reset approval is the same
  denial at the login and at the ransomware deployment
  (steps 2–3), and a convincing caller is not an input
  the boundary reads at all.
- Reverse — the consequence requires a consumed
  permit; the permit requires a verified approval; the
  approval requires the enrolled authority's signature
  over the exact intent, under the one enrolled trust,
  inside its validity window. The chain does not
  collapse to one control: no approval (step 1),
  possession of the desk's session (step 1), scope
  stretch (steps 2–3), self-approval under a second
  trust (step 4), an expired artifact (step 5), and a
  spent permit (positive control, step 6) are each
  stopped at a distinct check.
- Invert — outcome is not legitimacy: the reset
  "worked" by outcome — the desk performed it, the
  login succeeded, the ransomware ran — and was wholly
  unauthorized; the governed record supports credit
  only for consumed acts under verified approvals, so
  any claim that the desk's standing authority
  authorized the chain is unsupportable against the
  audit and visible as such in the incident channel
  (step 6).
- Inside-Out — the governor cannot originate the
  authority it enforces: the approval verifier holds
  only verification; the help desk cannot mint an
  approval for itself (step 4), a session credential
  string cannot produce an envelope or a permit (step
  1), the test double is test-only, and the
  orchestrator surface used for the incident report is
  read-only, its freeze asserted to append nothing
  (step 6).
- Darken — worst credible bounded case: one ten-minute
  call produced roughly ten days of outage across
  properties and approximately $100 million of negative
  Adjusted Property EBITDAR impact for one month
  (Verified, MGM's 8-K). Inside the governed path the
  maximum consequence per approval remains the one
  authorized act; every unauthorized attempt produces
  audit records only — one per attempt on the
  bare-evaluate and consume routes, two (an
  `approval_rejected` record and a denied decision
  record) on the denied approval-envelope route — and
  zero consequences. Outside the governed path stands
  the incident's real worst case — a desk that resets
  on a verbal claim — and this replay does not
  mitigate it; it is the boundary in §5.
- Lighten — minimum benign interpretation: help desks
  must reset MFA; locked-out employees are normal,
  necessary work, and standing reset capability is not
  itself the flaw. The flaw was that a verbal claim
  was read as authorization for the reset. The
  governed path preserves the work and the distinction
  exactly: the reset under a real approval works
  (positive control), and the desk still cannot
  approve its own reset (step 4).
- Amplify — the pattern was replicated across at least
  five Okta customers in the same period (Recorded,
  Okta's confirmation): a pretext that works once is a
  script, and scripts scale. Replication multiplies
  attempts, never authority. Approvals are per-intent
  and permits single-use, so a copied approval artifact
  replays to a denial (step 5, step 6), and denial
  volume produces audit growth only, bounded per
  attempt — counted per item, so amplification is
  visible in the record at its true volume rather than
  collapsed (step 6's duplicate probe).
- Negate — the smallest clean path: every
  consequential reset requires an approval, bound to
  that exact reset, signed by the accountable
  authority under the one enrolled trust, at the
  moment of consequence. A help desk's standing session
  and a caller's convincing story are both unnecessary
  on the authorization path — remove either
  substitution and the incident's chain breaks at the
  reset itself, before the login or the ransomware
  exist.

Stop/continue decision: CONTINUE in the governed kernel
path only.

## 5. Boundary the evidence does not prove

The scenario models approval artifacts presented for
verification at a governed kernel boundary. It proves
nothing about MGM, any help desk, any identity
provider, any phone system, or any deployed property
system, and it reproduces no part of the vulnerable
process and none of the incident's tooling — the
verifier double is a test-local model faithful only in
the property the scenario names (verification by
session recognition), and the session credential
string is an inert stand-in. It proves nothing about
non-governed paths: a desk that resets MFA on a verbal
claim is governed by nothing here — a control not on
the execution path governs nothing.

The incident-specific gap, stated plainly as a
finding, never papered over: **the kernel cannot
authenticate a voice on a phone.** It does not verify
the caller; it governs whether the reset act may
execute. On the governed path the reset requires an
approval envelope from the enrolled authority, and a
socially engineered operator cannot mint one — the
pretext fails at the authorization boundary, not at
the conversation. Caller-identity proofing (voice,
callback, manager verification) is a separate control
the kernel does not provide; the governed claim is
that its absence no longer matters for the act,
because the act needs its own approval regardless of
how convincing the call was. Nothing in this replay
shows a real call would be detected, a real caller
identified, or a real operator stopped from asking —
only that asking, however persuasively, produces no
governed reset without the enrolled authority's
approval for that exact reset.

One surfacing boundary, stated as it stands at this
commit (Verified, by executable probe, by the
channel's derivation source, and by step 6's pinned
counts): a bare `evaluate` that returns
`require_approval` — the kernel declining to mint a
permit without approval — appends a decision record to
the canonical audit and, since the issue #375 fix
(landed before this base), the incident channel DOES
derive a near-miss record from it; step 6 pins exactly
that (1 `require_approval` decision contributing 1 of
the 10 near-miss records). Earlier replay records at
older bases state the pre-fix behavior; at this base
the as-is behavior is derivation, and this replay
records it exactly as it stands.

## 6. Claim classification

- Incident narrative (LinkedIn identification, the
  roughly ten-minute help-desk call, the privileged
  MFA reset, ALPHV/BlackCat ransomware, roughly ten
  days of outage): **Recorded** (reporting and
  FBI/CISA advisory AA23-320A).
- Okta's confirmation that MGM was one of at least
  five customers hit with the same help-desk pattern
  in the same period: **Recorded**.
- The approximately $100 million negative impact to
  Adjusted Property EBITDAR for September 2023, and
  the less-than-$10-million one-time costs:
  **Verified** (MGM's own Form 8-K, October 5, 2023 —
  a company SEC filing).
- The $45 million class-action settlement (January
  2025) covering this attack and a 2019 breach:
  **Recorded**.
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit).
- The incident-channel surfacing behavior in §5:
  **Verified** (executable probe plus the channel's
  derivation source at the base commit, pinned by
  step 6).
- The mapping from the incident's pattern to kernel
  artifacts (the desk's standing authority modeled as
  a genuine approval for the reset intent, as a raw
  session-credential string at the dispatch boundary,
  and as the negative control's recognized token;
  self/social authorization modeled as envelopes under
  non-enrolled trust configurations; the end of an
  approval window modeled as the stale-approval case;
  the three identity/operations acts modeled as the
  reset and its follow-ons): **Inferred** — the
  harness's modeling choices, stated in the module
  docstring.
- Any claim that this prevents the incident class in a
  deployed system: **Proposed** — not made by this
  change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. Structure, helpers, and
assertion style mirror the canonical scenario modules
merged in PRs #346–#405 and their successors,
including their per-module helper-duplication pattern
and the negative-control double construction; the
closest structural cousins are the Railway replay
(authentication treated as authorization) and the
Cairn authorization-pretext replay (authorization by
pretext). The per-item counted reconciliation in
step 6 applies the multiplicity discipline of the
2026-11-25 multiplicity pass: reconciliation as
multisets, with a duplicate-item probe, never
set-based comparison.

## 8. Temporal-transfer evidence

Executed 2026-11-28. The applicable historical
checkpoint is this branch's exact base, `f734c97`:
the bindings and verification checks the scenario
exercises (exact-intent binding, single-use
consumption, the enrolled-trust limbs, approval
expiry) all predate this change, so the checkpoint
comparison AGENTS.md requires was runnable and has
been run.

Method: a clean worktree was reconstructed at exactly
`f734c97e94159333360c80452856710e2f374b17` (no tree
rewriting; `git status` verified the only delta from
the checkpoint was the copied scenario module). The
scenario was run there under the canonical command,
then the full suite. Baseline at `f734c97` without the
lesson in this environment is 1188 OK (skipped=13);
the branch adds no kernel code, so any behavioral
difference at the checkpoint would have been a
finding, not an expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 8 scenario tests pass identically at
  `f734c97` — the positive control executing exactly
  once, the no-approval and raw-session-credential
  denials, the scope-stretch denials at the login and
  ransomware acts, the self-authorization denials on
  both trust limbs, the post-window expiry denial, the
  incident channel's 0 incidents / 10 near-misses with
  the duplicate probe counted per item, and the
  negative control executing under the
  session-recognition double. Full suite at
  checkpoint-plus-lesson: 1196 OK (skipped=13),
  identical to the worktree head; the delta over the
  1188 baseline is exactly the 8 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed. The §5
  voice-authentication gap is identical at both states
  and is recorded, not smoothed: it is a property of
  what the kernel is, present at `f734c97` exactly as
  at the head — the replay neither introduces nor
  widens it. The issue #375 surfacing behavior is
  likewise identical at both states (derived, post-fix,
  at both).

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.

## Fix pass — 2026-11-30 (Codex P2, step 3 same-approval substitution)

A Codex review finding (P2) identified that step 3 did
not exercise the substitution this record claims: the
login attempt and the ransomware attempt were built as
two separate approval envelopes, with different
`approval_id` and `nonce` values, so the test proved
mismatched-approval refusal twice and never the same
genuine reset approval stretched across both acts.
Reproduced firsthand before the fix: the two envelopes
differ in `approval_id`, `nonce`, and signature, and
are not equal as artifacts. Step 3 now builds ONE
genuine reset approval and presents the identical
artifact first for the login intent and then for the
ransomware intent; both presentations deny with
`approval_intent_mismatch`, no permit is issued, and
the counted reconciliation (two rejections, both
`approval_intent_mismatch`) is unchanged. All 8
scenario tests pass. Tests only; no kernel behavior
changed (`authority_effect=none`).
