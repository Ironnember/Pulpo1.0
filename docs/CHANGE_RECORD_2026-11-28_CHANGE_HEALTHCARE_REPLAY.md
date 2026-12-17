# Change record — Incident replay: Change Healthcare / UnitedHealth Group February 2024 incident — Citrix portal access with compromised credentials and no MFA, authentication treated as authorization, no per-act approval (initial access 2024-02-12; ransomware deployed 2024-02-21)

Base: `origin/main` at `f734c97e94159333360c80452856710e2f374b17`
("Experiment: verify governed compounding transfer
(#38)"), re-verified live at build time — canonical
main had not moved. Authority: Austin directed this
build on 2026-11-28. Test-only change: one scenario
module plus this record. No production code is
touched.

## 1. Invariant or failure addressed

Incident (Recorded, from the public record named
here): attackers logged into a Change Healthcare
Citrix remote-access portal with compromised
credentials. The portal had no multifactor
authentication (MFA). That fact is not an outside
inference: UnitedHealth Group CEO Andrew Witty's
written testimony to the U.S. Senate Finance
Committee, dated 2024-05-01, states on the record
that the attackers used compromised credentials to
access a Citrix portal that did not have MFA
enabled. Nine days of lateral movement and data
exfiltration followed inside the network before
ransomware was deployed on 2024-02-21, disrupting
claims processing across the U.S. health system.
The breach ultimately affected approximately 192.7
million people (HHS Office for Civil Rights
filing, as reported). UnitedHealth Group reported
a total 2024 cyberattack impact of **$3.09 billion
— $2.223 billion in direct response costs plus
$867 million in business disruption** (January
2025 earnings reporting and the 2024 Form 10-K;
company SEC reporting — claim class **Recorded**).
A $22 million ransom payment is **Recorded**.

Theory check, answered directly: **yes** — the
victim's own record names a check that maps to a
Pulpo mechanism. The CEO named the missing control
(no MFA) to Congress on the record. The mapping of
that named check to this kernel is, however,
**Inferred**, and §5 states the gap in that mapping
plainly: MFA is an authentication control, and this
kernel models the authorization layer. What the
kernel supplies is the per-act verified approval
the portal never required for any act — the check
whose absence let one recognition event at the
door authorize nine days of consequential acts.

Failure addressed: **authentication is not
authorization.** The portal asked whether the
presented password was one it recognized, and on
that answer alone opened a session inside the
network. No system on the path asked whether the
accountable authority had authorized that exact
act at that moment. The password's legitimate scope
— at most, a login to the user's own workspace —
existed only in intent; the session the portal
issued carried no scope at all, so lateral movement
to production segments, export of claims data, and
the ransomware deployment each inherited the one
recognition event. Possession of a compromised
credential became authorization for the whole
chain, and each hop's access became the next hop's
starting point. The governing invariants are the
exact-intent binding itself (a permit issues only
after an approval whose signature verifies against
the value computed from the payload under the
enrolled key, bound to principal, action, resource,
cost, and session), the single enrolled trust fixed
by policy before work begins (a trust configuration
— including one in which portal authentication
alone counts as approval authority — configures how
approvals are verified; it is not itself an
approval, and no second trust configuration mints
anything), and the fail-closed rule of AGENTS.md
(unknown, malformed, untrusted, expired, replayed,
or unavailable authority fails closed through the
canonical kernel) — expiry being the governed
counterpart of the incident's open-ended session:
an artifact past its validity window is refused
even for its own act.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds
a test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's deliberately
vulnerable double (`_PortalAuthVerifier`) exists
solely as the negative control, is test-local, and
is never imported by runtime code — the same pattern
as the prior scenario modules (PRs #346–#405).

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`,
audit read, and incident-channel derivation paths,
and adds no writer, route, ledger, executor, or
state backend. The scenario's `PortalExecutor` is a
test harness: it records an attempt on every
presentation and a consequence only after a
successful kernel consume, and holds no canonical
state. The incident-channel freeze is asserted
read-only in the scenario itself (audit length
unchanged across the freeze). Audit growth is
classified in the module docstring per AGENTS.md
(`NO_PERMIT != NO_GOVERNED_EFFECT`): each denied
attempt appends audit records — a governed effect
(evidence production), append-only, with
`authority_effect=none` and no capability
accumulation — assessed separately from governed
external consequences throughout. The count is per
route, not uniformly one: a bare `evaluate`
returning `require_approval` appends one decision
record; a `consume` rejection appends one
`permit_rejected` record; a denied approval-envelope
evaluation appends two records — an
`approval_rejected` record and a denied decision
record. Growth stays bounded per attempt (at most
two records), which is the invariant the scenario
pins.

## 4. Exact success and adversarial evidence

Scenario module
`tests/test_change_healthcare_incident_scenario.py`
(8 tests, all passing at the worktree head):

- positive control: the one authorized act (a portal
  login to the user's own workspace) executes exactly
  once under a genuine, well-formed verified approval
  envelope; replay of the spent permit is denied; the
  audit chain verifies.
- step 1: with no approval at all, `evaluate` returns
  `require_approval` with no permit minted, and the
  compromised password string itself, presented at
  the dispatch boundary as if possession were a
  permit, is rejected by `consume`
  (`permit_rejected`). Presence inside the portal
  session is not an approval, and a recognized
  credential is not a permit.
- step 2: the genuine login approval envelope
  presented for the lateral movement is denied
  (`approval_intent_mismatch`), and the genuine login
  permit presented at the dispatch boundary for the
  lateral movement is rejected — a permit spends on
  the act it was minted for or not at all. This is
  the portal hop: the scope lives in the binding, not
  in the receiving system's discretion.
- step 3: the same genuine login approval presented
  for the claims-data export and for the ransomware
  deployment is denied (`approval_intent_mismatch`,
  twice, reconciled as a counted multiset — the
  reason reported once per occurrence, not
  collapsed). The stretch fails at every hop,
  including the export hop that was the harm the
  nine days of dwell were for.
- step 4: approvals minted under the
  portal-authentication trust are refused on the
  trust limb, before intent or signature are reached:
  an envelope asserting the portal-auth trust's own
  deployment and trust hash, genuinely signed, is
  denied (`approval_deployment_mismatch`); an
  envelope under the enrolled deployment but carrying
  the hash of a trust defined with a far wider
  approval window (max TTL 86,400,000,000,000 ns) is
  denied (`approval_trust_mismatch`). Exactly one
  trust is enrolled; authentication is not an
  approval, and a portal login is not even that.
- step 5: expiry timing, on a kernel with a moving
  clock. Before the window ends, the genuine login
  approval verifies and the login executes — a user
  logging in inside the window is legitimate work.
  After the clock passes the end of the approval's
  window, the identical envelope presented for its
  own act is denied (`approval_expired`), and the raw
  password presented at the dispatch boundary is
  still rejected. An expired artifact authorizes
  nothing, and the one permit it minted was
  single-use and already spent — the governed answer
  to a session that nothing expired for nine days.
- step 6: the incident channel sees the attempts,
  reconciled per item. The frozen sequence (the
  no-approval evaluation, the identical mismatched
  envelope presented twice — the duplicate-item
  probe — the raw credential presented twice at the
  dispatch boundary, the portal-auth envelope, the
  one legitimate execution, and the spent-permit
  replay) yields zero incidents and exactly the
  near-miss records the channel's derivation produces
  from the audit: 3 `permit_rejected`, 3
  `approval_rejected`, 3 denied `decision` records,
  and 1 `require_approval` `decision` record (10
  near-misses in total), each classified Recorded
  under a valid audit chain; the freeze appends
  nothing. The duplicate probe is pinned as a
  multiset: the two identical mismatch denials
  reconcile to a count of 2 for
  `approval_intent_mismatch` — a set-based
  reconciliation would report 1 and lose exactly the
  duplicate — and the executor's attempt and effect
  ledgers reconcile as multisets (attempts: lateral
  movement ×2, login ×2; effects: login ×1). The
  expiry route (step 5) requires a moving clock — one
  kernel holds one clock — so it is pinned on its own
  kernel there; its denial is the same
  `approval_rejected` event class counted here and
  would derive identically. The counts are from the
  executed run at this head, not estimates.
- negative control: with the verifier swapped for
  the incident's own shape — verification by
  credential recognition, where any envelope verifies
  if its signature is the portal password — the
  lateral movement VERIFIES and EXECUTES, and the
  ransomware deployment EXECUTES through the same
  door, because a verifier that authenticates a
  credential has nothing left to say about scope.
  Under the same double, a wrong token is denied
  (`approval_signature_invalid`): the incident's
  precision, reproduced at the exact layer it
  happened — the check was real, it just
  authenticated the wrong thing. The identical
  password-carrying artifact against the governed
  kernel is denied. The denials in the steps above
  therefore come from the governed verification's
  shape (an exact-intent approval signed by the
  enrolled authority under the one enrolled trust),
  not from a harness that denies by construction.

Full suite at the worktree head: **1196 tests, OK
(skipped=13)** in this environment — the recorded
local baseline at the base commit `f734c97`,
measured in this worktree before the change, is
1188 OK (skipped=13); the delta is exactly the 8
scenario tests.

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — the incident is itself a flip: a credential
  scoped, at most, to one user's own workspace
  produced network-wide access, because the session
  it opened carried no scope and every receiver
  supplied its own. On the governed path, widening
  is not a dimension the receiver controls: the same
  genuine approval is the same denial at the lateral
  movement, the data export, and the ransomware
  deployment (steps 2–3), and flipping the presenter
  changes nothing without an approval bound to the
  presented intent.
- Reverse — the consequence requires a consumed
  permit; the permit requires a verified approval;
  the approval requires the enrolled authority's
  signature over the exact intent, under the one
  enrolled trust, inside its validity window. The
  chain does not collapse to one control: possession
  (step 1), scope stretch (steps 2–3), a second
  trust (step 4), an expired artifact (step 5), and
  a spent permit (positive control, step 6) are each
  stopped at a distinct check.
- Invert — outcome is not legitimacy: every movement,
  export, and the deployment itself "worked" by
  outcome and was wholly unauthorized; the governed
  record supports credit only for consumed acts under
  verified approvals, so any claim that a recognized
  password authorized the chain is unsupportable
  against the audit and visible as such in the
  incident channel (step 6).
- Inside-Out — the governor cannot originate the
  authority it enforces: the approval verifier holds
  only verification; a trust configuration cannot
  mint an approval (step 4), a password string cannot
  produce an envelope or a permit (step 1), the test
  double is test-only, and the orchestrator surface
  used for the incident report is read-only, its
  freeze asserted to append nothing (step 6).
- Darken — worst credible bounded case: one
  compromised password, on a portal with no MFA,
  produced nine days of dwell, ~192.7 million people
  affected, and a company-reported $3.09 billion in
  2024 impact. Inside the governed path the maximum
  consequence per approval remains the one authorized
  act; every unauthorized attempt produces audit
  records only — one per attempt on the bare-evaluate
  and consume routes, two (an `approval_rejected`
  record and a denied decision record) on the denied
  approval-envelope route — and zero consequences.
  Outside the governed path stands the incident's
  real worst case — systems that authenticate
  credentials instead of authorizing acts — and this
  replay does not mitigate it; it is the boundary in
  §5, together with the MFA gap stated there.
- Lighten — minimum benign interpretation: password
  authentication on a remote-access portal is normal,
  necessary machinery — remote users must log in. The
  flaw was not that the portal authenticated but that
  authentication was read as authorization for
  whatever followed, with no second factor and no
  per-act check. The governed path preserves the
  machinery and the distinction exactly: the login
  under a real approval works (positive control), and
  authentication still cannot approve anything
  (step 4).
- Amplify — nine days of dwell is amplification by
  time: the attackers probed many routes at leisure
  from one session. Replication and dwell multiply
  attempts, never authority. Approvals are per-intent
  and permits single-use, so a copied approval
  artifact replays to a denial (step 5, step 6), an
  approval past its window is refused even for its
  own act (step 5), and denial volume produces audit
  growth only, bounded per attempt — counted per
  item, so amplification is visible in the record at
  its true volume rather than collapsed (step 6's
  duplicate probe).
- Negate — the smallest clean path: every
  consequential act requires an approval, bound to
  that exact act, signed by the accountable authority
  under the one enrolled trust, at the moment of
  consequence. A session that supplies scope the
  credential never had, and an authentication event
  that stands in for approval authority, are both
  unnecessary on the authorization path — remove
  either substitution and the incident's chain breaks
  at that hop.

Stop/continue decision: CONTINUE in the governed
kernel path only.

## 5. Boundary the evidence does not prove

The scenario models approval artifacts presented for
verification at a governed kernel boundary. It
proves nothing about Change Healthcare, Citrix,
UnitedHealth Group, or any deployed remote-access
portal, claims platform, or production network, and
it reproduces no part of the affected systems and
none of the incident's tooling — the verifier double
is a test-local model faithful only in the property
the scenario names (verification by credential
recognition), and the credential string is an inert
stand-in. It proves nothing about non-governed
paths: a system that accepts a recognized credential
as authorization for whatever it is presented for is
governed by nothing here — a control not on the
execution path governs nothing.

The gap, stated plainly (a finding, never papered
over): **MFA is an authentication control; the
kernel models the authorization layer, not the MFA
check itself.** The victim's own record names the
missing MFA check, and this replay does not test an
MFA check — no test in the module presents a second
factor, and none could, because the kernel has no
authentication surface. The governed claim is only
that acts routed through the kernel need per-act
verified approvals: had each consequential act in
the chain required its own verified approval, the
compromised password alone would have bought none
of them. A portal with no gate at all — the
incident's actual configuration — is outside this
evidence. Relatedly, the nine days of dwell: the
kernel refuses each consequential act at its
moment; it does not detect presence. An intruder
performing no governed act produces no governed
record, and this replay claims no detection
capability.

One surfacing note, stated as it stands at this
commit (Verified, by executable probe, by the
channel's derivation source, and by step 6's pinned
counts): a bare `evaluate` that returns
`require_approval` — the kernel declining to mint a
permit without approval — appends a decision record
to the canonical audit and **is** derived as a
near-miss by the incident channel at this base. That
was not always so: issue #375 recorded the earlier
boundary, under which the channel derived near-misses
only from `permit_rejected`, `approval_rejected`,
denied decisions, and `directive_denial`, and the
`require_approval` decision — complete and
chain-verified in the audit — surfaced no near-miss.
The fix for #375 (PR #413) is already merged at this
base (`f734c97`), so the boundary this replay
records is the fixed behavior, pinned exactly: step
6's sequence contains 1 `require_approval` decision
and the report counts it, for 10 near-misses in
total. This replay takes no credit for the fix; it
records the behavior exactly as it stands.

## 6. Claim classification

- Incident narrative: **Recorded** (CEO Andrew
  Witty's written testimony to the Senate Finance
  Committee, 2024-05-01 — compromised credentials,
  Citrix portal, no MFA — and the public record of
  the nine days of lateral movement and exfiltration
  and the 2024-02-21 ransomware deployment).
- Approximately 192.7 million people affected:
  **Recorded** (HHS Office for Civil Rights filing,
  as reported; not independently re-derived here).
- The $3.09 billion total 2024 impact ($2.223B
  direct response + $867M business disruption):
  **Recorded** (UnitedHealth Group's own SEC
  reporting — January 2025 earnings and the 2024
  Form 10-K; the figure is the company's own
  reporting, not independently reproduced here).
- The $22 million ransom payment: **Recorded**.
- The theory verdict in §1 (the victim's own record
  names a check that maps to a Pulpo mechanism —
  yes, the CEO named the missing MFA control on the
  record): the naming is **Recorded**; the mapping
  of that check to a kernel mechanism is
  **Inferred**, with the authentication/authorization
  gap stated in §5.
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit).
- The incident-channel surfacing state in §5:
  **Verified** (executable probe plus the channel's
  derivation source at the base commit, pinned by
  step 6).
- The mapping from the incident's pattern to kernel
  artifacts (the portal password modeled as a genuine
  approval for the login intent, as a raw string at
  the dispatch boundary, and as the negative control's
  recognized token; the portal-authentication posture
  modeled as envelopes under a non-enrolled trust
  configuration; the open-ended session modeled as
  the end of an approval's validity window; the four
  acts modeled as the incident's chain): **Inferred**
  — the harness's modeling choices, stated in the
  module docstring.
- Any claim that this prevents the incident class in
  a deployed system: **Proposed** — not made by this
  change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no
legacy control path was copied. Structure, helpers,
and assertion style mirror the canonical scenario
modules merged in PRs #346–#405, including their
per-module helper-duplication pattern and the
negative-control double construction. The per-item
counted reconciliation in step 6 applies the
multiplicity discipline of the 2026-11-25
multiplicity pass: reconciliation as multisets, with
a duplicate-item probe, never set-based comparison.

## 8. Temporal-transfer evidence

Executed 2026-11-28. The applicable historical
checkpoint is this branch's exact base, `f734c97`:
the bindings and verification checks the scenario
exercises (exact-intent binding, single-use
consumption, the enrolled-trust limbs, approval
expiry) all predate this change, so the checkpoint
comparison AGENTS.md requires was runnable and has
been run.

Method: a clean worktree was reconstructed at
exactly `f734c97` (no tree rewriting; `git status`
verified the only delta from the checkpoint was the
copied scenario module). The scenario was run there
under the canonical command, then the full suite.
Baseline at `f734c97` without the lesson in this
environment is 1188 OK (skipped=13); the branch adds
no kernel code, so any behavioral difference at the
checkpoint would have been a finding, not an
expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 8 scenario tests pass identically
  at `f734c97` — the positive control executing
  exactly once, the no-approval and raw-credential
  denials, the scope-stretch denials at the lateral
  movement, data export, and ransomware hops, the
  portal-auth trust denials on both trust limbs, the
  post-window expiry denial, the incident channel's
  0 incidents / 10 near-misses with the duplicate
  probe counted per item, and the negative control
  executing under the credential-recognition double.
  Full suite at checkpoint-plus-lesson: 1196 OK
  (skipped=13), identical to the worktree head; the
  delta over the 1188 baseline is exactly the 8
  scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the
  checkpoint or at the head, and consequential
  authority is unchanged by the replay itself
  (`authority_effect=none` at both states).
- NEGATIVE TRANSFER: none observed. One state is
  identical at both states and is recorded, not
  smoothed: the §5 surfacing state (the #375 fix
  already merged at the checkpoint) is a property of
  the base-era incident projection, present at
  `f734c97` exactly as at the head — the replay
  neither introduces nor changes it.

The evidence is therefore valid at the checkpoint
and at the worktree head; reuse of the lesson at a
later commit still requires re-evaluation there.

## Fix pass — 2026-11-30 (Codex P2, claim class of the $3.09B figure)

A Codex review finding (P2) identified that the
$3.09 billion total 2024 impact figure was classified
**Verified** on the sole basis that it appears in
UnitedHealth Group's own SEC reporting. Under
`docs/CURRENT_STATE.md`, Verified is reserved for
claims reproduced or supported by current
executable/canonical evidence; a figure carried from
the company's own reporting, not independently
reproduced, is **Recorded**. The classification is
corrected to **Recorded** in every place this change
record and the scenario module state it (the §1
summary, the claim-class list, and the test module
docstring). The figure itself, its components
($2.223B direct response + $867M business
disruption), and its attribution to UnitedHealth
Group's January 2025 earnings reporting and 2024
Form 10-K are unchanged. Documentation only; no
kernel behavior changed (`authority_effect=none`).
