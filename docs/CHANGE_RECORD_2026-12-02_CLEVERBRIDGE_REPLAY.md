# Change record — Incident replay: Cleverbridge cardholder-data copy (2026) — standing access to serve, spent on a copy no act authorized

Date: 2026-12-02. Branch: `replay/cleverbridge-cardholder-copy`.
Base: `8775fcf14bae327fcf6523997316181b1d014b56` (verified live at
build start; matches the recorded canonical anchor). Adds:
`tests/test_cleverbridge_incident_scenario.py` and this record.
Test-only. No kernel, policy, or runtime code changes.

Build provenance (Recorded): this build was first attempted on
2026-12-02 and stopped before any execution when a `git fetch`
inside the existing build clone tripped the VM execution-risk
check, per the flagged-code standard (review without executing;
fresh approval for the exact revision; disposable environment
only). Austin gave fresh approval for the exact revision in
words — "Approve the isolated Cleverbridge build at 8775fcf" —
and the build then proceeded from a fresh clone under `/tmp`,
with all test execution under `unshare -n` and `env -i`, no
credentials, no host mounts, no network during test execution.
The execution-risk check did not fire again inside the
disposable environment.

## 1. Invariant or failure addressed

The invariant: approval binds the exact intent — principal,
action, resource, cost, session — and access, however
legitimate, is not authority for an act. A corollary this
incident exercises: an act class the policy does not contain
cannot be authorized into being by any envelope, because the
policy check precedes every approval check.

The failure (Recorded, from Cleverbridge's own disclosure;
convergent reporting by BleepingComputer, The Register,
Cybernews, Infosecurity Magazine, Security Affairs):
Cleverbridge, an e-commerce / payment-processing provider,
detected unauthorized activity on November 4, 2026, took
systems offline to contain it, and restored all systems the
same day. Its investigation determined that a third party
copied payment card data stored on the platform. It was not
ransomware; no systems were encrypted. Affected individuals
began being notified on November 20, 2026; the notifications
(handled with TransUnion/Cyberscout) list card number, expiry
date, and card security code (CVV/CVC) among the copied data.

This replay models the copy act, not the intrusion — stated
plainly because the intrusion path and dwell time are not
public (Unknown), and a replay that invented an entry would
be fiction wearing a change record. The failure shape the
copy presents is an authorization failure with a single
shape: bulk egress of stored cardholder data executed under
standing platform access — access that existed to serve
transactions, spent on an act no transaction asked for.
Serving a record and extracting the dataset are different
acts that touch the same data; a control that authorizes the
resource and never the exact act cannot tell them apart.

Two unknowns shape the scenario's construction and are
carried as unknowns, not resolved by the modeling:

- Counts. Cleverbridge has not disclosed how many people or
  cards were affected. Its qualitative framing ("a limited
  amount of personal data," "a small amount of payment card
  data") is not a number. The scenario's bulk-copy cost
  (10,000) is a modeled dataset count (Proposed), present
  only to make the dataset act a different intent from a
  single-record serve in cost as well as action and
  resource.
- The security-code mode. It is Unknown whether the copied
  CVVs were retained post-authorization or intercepted in
  processing; Cleverbridge has not explained it, and The
  Register flags the question explicitly. That PCI DSS
  prohibits storing a CVV post-authorization, even
  encrypted, is Verified as a standard; which failure mode
  applies here is Unknown. The scenario encodes the two
  arms separately (steps 3 and 4) and asserts neither.

A source variance is likewise carried, not settled: one
notification variant states no other personal data
(name/contact/billing) was copied; The Register's version of
the notification also lists contact details. The scenario
asserts nothing about personal-data scope.

## 2. Authority gained, narrowed, or left unchanged

None. This change adds a scenario test module and this
record. It gains no authority, narrows none, and leaves
every existing authority exactly as it was
(`authority_effect=none`). The scenario exercises the
kernel's existing exact-intent binding, single-use
consumption, enrolled-trust limbs, approval expiry, and
policy-layer action exclusion at the base commit; it
introduces no new issuance, consumption, or verification
path.

## 3. Canonical state mutations introduced or exposed

None in runtime code. The module appends nothing to any
canonical store outside the test process's own kernels.

Inside the scenario, governed state changes are the
kernel's own and are classified per AGENTS.md
(`NO_PERMIT != NO_GOVERNED_EFFECT`): a denied attempt
appends audit records, counted per route — a bare evaluate
returning `require_approval` appends one decision record; a
consume rejection appends one `permit_rejected` record; a
denied approval-envelope evaluation appends two records (an
`approval_rejected` record and a denied decision record); a
policy-layer denial (`action_not_allowed`) appends one
decision record and no `approval_rejected` record, because
the approval path is never reached. That growth is evidence
production: append-only, bounded at two records per attempt,
and it alters no authority and accumulates no capability.
The one governed external consequence in the scenario — the
permitted consume recorded in the executor's effect ledger —
occurs exactly once per test that executes the legitimate
serve, and only under a verified approval for that exact
intent.

## 4. Exact success and adversarial evidence

Executed 2026-12-02 in the disposable environment described
above (`unshare -n`, `env -i`, `/tmp` working copies, the
repo's canonical unittest command). Scenario module:
10 tests.

Success evidence (Verified — executed at the branch head):

- Positive control: a genuine approval envelope for the
  serve intent verifies (`allow` / `verified_approval`),
  the serve executes exactly once, and the same permit
  cannot serve twice (single-use; the replay is rejected).
- Step 8's frozen sequence: the consequence ledger shows
  exactly one effect — the authorized serve, once — across
  the full attempt chain, with attempts and effects
  reconciled as multisets, duplicates counted per
  occurrence.

Adversarial evidence (Verified — executed at the branch
head; every denial below is a kernel decision, not a
harness refusal):

- Step 1: the bulk copy with no approval returns
  `require_approval` / `approval_required` and mints
  nothing; the platform session credential presented at
  the dispatch boundary as a permit is rejected at
  consume (`permit_rejected` ×1).
- Step 2: the genuine serve envelope presented for the
  bulk copy is denied `approval_intent_mismatch`; the
  genuine serve permit presented at consume for the copy
  is rejected. Governed egress would require a permit
  bound to the exact egress intent; none exists in this
  scenario.
- Step 3 (security-code copy, intercepted arm): a bare
  evaluate returns `require_approval`; the genuine serve
  envelope — same resource, different act — is denied
  `approval_intent_mismatch`; the serve permit at consume
  for the security-code copy is rejected.
- Step 4 (retention, retained arm): the retention intent
  is denied `action_not_allowed` on a bare evaluate, and
  a genuine envelope from the enrolled authority, honestly
  signed over that exact intent, is denied with the same
  reason, producing zero `approval_rejected` records —
  the policy check precedes the approval path, so no
  envelope can authorize the act class into being.
- Step 5 (substitution regression, the named step): the
  serve envelope presented for the security-code copy
  twice and the serve permit presented at consume for it
  twice are all refused on the governed kernel. On the
  same approval record and effect log (the effect log
  produced under the session-recognition double: serve
  and security-code copy both executed on the shared
  resource), a resource-only reconciliation reports ZERO
  unauthorized — the copy reads as covered by the serve
  approval — while full-intent reconciliation reports the
  copy unauthorized (counted once) and zero missing. The
  resource-only comparator is a deliberately blind,
  test-local function, labeled as the #437/#438 defect
  class and used nowhere else in the module.
- Step 6: approvals for the copy minted under the
  platform operation's own deployment are denied
  `approval_deployment_mismatch`; under a widened trust
  (far larger approval window, enrolled deployment) they
  are denied `approval_trust_mismatch`. Both refusals
  land on the trust limb, before intent or signature.
- Step 7: inside its window the genuine serve approval
  verifies and executes; after the window the same
  envelope is denied `approval_expired` even for its own
  act, and the raw session credential remains not a
  permit.
- Step 8: the incident channel derives 0 incidents and
  10 near-misses from the frozen sequence (3
  `permit_rejected` + 3 `approval_rejected` + 3 denied
  decisions + 1 `require_approval` decision), each
  near-miss Recorded, counted per item on both sides of
  the derivation; freezing the report appends nothing to
  the audit. The step's full-intent reconciliation
  against the one granted approval shows zero
  unauthorized and zero missing.
- Negative control: with the verifier swapped for a
  session-recognition double (verification = possession
  of the platform session credential), the bulk copy and
  the security-code copy both verify, mint, and EXECUTE —
  the incident reproduced at the authorization layer.
  The same double refuses a wrong token
  (`approval_signature_invalid`): the check was real; it
  authenticated the wrong thing. The retention intent is
  denied `action_not_allowed` even under the double —
  the policy layer precedes verification, so a widened
  verifier cannot widen the policy. The identical
  session-carrying artifact against the governed kernel
  is denied `approval_signature_invalid`.

Adversarial transformation review (per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`; analytical only,
grants no authority):

- Flip — the incident is itself a flip: the strongest
  legitimate access on the platform (the service's own
  standing access, granted to serve transactions) became
  the extraction path. The scenario flips it back: the
  same access, presented for the copy, is refused at
  every route — no approval, stretched approval,
  self-approval, expired approval.
- Reverse — the consequence requires a consumed permit
  bound to the copy's exact intent hash; reversing the
  flow (effect first, justification later) has no route:
  the executor records an effect only after a successful
  consume, and reconciliation counts any effect without
  a matching approval as unauthorized.
- Invert — outcome is not legitimacy: a copied dataset
  is not an authorized dataset because the copying
  channel was legitimate. The scenario's positive
  control and negative control hold the channel constant
  and vary only the verification shape, isolating the
  authorization check as the difference.
- Inside-Out — the governor cannot originate the act:
  the kernel mints only against a verified envelope from
  the enrolled authority under the one enrolled trust;
  the platform operation minting under its own deployment
  or a widened trust is refused on the trust limb
  (step 6).
- Darken — worst credible bounded case: the copy is not
  one record but the dataset, including the field PCI
  prohibits retaining. The scenario's copy intent
  carries dataset cost, and the security-code arms are
  encoded at their worst (existence itself, step 4) as
  well as their least (in-flight copy, step 3) — and
  the Darken case for the aggregate is named in §5:
  many individually-authorized serves aggregating to
  extraction, which per-act refusal cannot see.
- Lighten — minimum benign interpretation: perhaps the
  codes were intercepted in flight rather than retained,
  and the personal-data scope was the narrower variant.
  The scenario survives the lightest reading: step 3's
  arm needs no retention at all, and the module asserts
  nothing about personal-data scope.
- Amplify — the copy's economics were amplification: one
  standing access, dataset-scale consequence. The
  scenario keeps cost inside the bound intent, so a
  one-record approval cannot be stretched to a dataset
  act in cost any more than in action (step 2), and the
  duplicate presentations in steps 5 and 8 are counted
  per occurrence, so volume cannot hide inside a set.
- Negate — the smallest clean path: every denial in the
  module follows from one negation — access is not
  authority. Remove any single check (intent binding,
  trust limbs, expiry, policy exclusion) and a named
  step fails; the negative control shows the whole
  incident returning when verification is negated down
  to session recognition.

Stop/continue decision: CONTINUE in the governed kernel
path only — exactly one governed external consequence is
permitted per correctly verified approval, and any
platform that treats standing service access as
authorization for dataset copies (the incident's own
class) remains outside this evidence and open.

## 5. Boundary the evidence does not prove

- The intrusion is not modeled. How the third party
  obtained the access the copy rode is Unknown and
  unexamined by this evidence; the replay begins where
  the public record does — at the copy.
- Which security-code arm happened is not determined.
  Steps 3 and 4 prove the governed refusal under each
  arm separately; they do not prove which arm is the
  incident's. If the retained arm is what happened, its
  originating failure lived in the platform's data layer
  — what its storage accepted. The kernel enforces a
  policy's exclusions fail-closed; it cannot write the
  policy, and this evidence does not show that any real
  platform's policy excludes the retention act class.
- Cumulative in-limit serves are a detection and
  reconciliation matter, not per-act prevention. An
  approver who genuinely approves many single-record
  serves, or many services each holding legitimate serve
  approvals, can aggregate toward mass extraction one
  authorized record at a time: every individual act was
  authorized, and the harm lives in the total. Per-act
  prevention cannot see a total; reconciliation can —
  volume reconciled against expectation is the control
  that catches the aggregate, and it is a detection
  control, not a refusal.
- The approver itself is out of scope: the kernel binds
  an approval to the act it approves; it does not judge
  whether a transaction is genuine, and it cannot
  prevent an enrolled approver from approving a copy
  outright. The governed claim is the narrower one the
  incident violated: access alone authorizes nothing.
- Nothing here is evidence about Cleverbridge's actual
  systems, controls, or remediation, none of which route
  through this kernel. A control not on the execution
  path governs nothing.

## 6. Claim classification

- Incident core (unauthorized activity detected
  November 4, 2026; containment and restoration the same
  day; a third party copied payment card data stored on
  the platform; not ransomware, nothing encrypted;
  notifications began November 20, 2026, via
  TransUnion/Cyberscout): Recorded — Cleverbridge's own
  disclosure, convergently reported.
- Copied fields (card number, expiry, card security
  code): Recorded — the breach notification as reported
  by BleepingComputer and The Register.
- Personal-data scope beyond card data: Recorded as a
  variance — the notification variants differ (one
  states no other personal data was copied; The
  Register's also lists contact details). Not settled,
  and the scenario asserts nothing about it.
- Counts of people/cards affected: Unknown — undisclosed.
- Intrusion path and dwell time: Unknown — not public.
- Security-code mode (retained post-authorization vs.
  intercepted in processing): Unknown — Cleverbridge has
  not explained it. The PCI DSS prohibition on
  post-authorization CVV storage is Verified as a
  standard.
- The replay's mapping (serve = the legitimate act; the
  bulk copy and the security-code copy = the intruder's
  acts; field scope carried by the action; the session
  credential as the standing-access stand-in): Inferred /
  Proposed, stated in the module docstring so it can be
  argued with. The bulk copy's cost (10,000) is a modeled
  count, Proposed — not the incident's figure.
- All kernel-behavior claims in §4: Verified — executable
  evidence at the exact commits named in §8.
- Temporal-transfer claims in §8: Verified — executed at
  both states in the same environment.

## 7. Legacy behavior source

The scenario's structure follows the merged incident
replays on canonical main — most closely the Coinbase
insider-bribery replay (PR #434), whose harness shape
(session credential as standing access, genuine approval
for exactly one act, self-approval under a sibling trust,
approval-window expiry, counted incident-channel
reconciliation, session-recognition negative control) is
reused as a form. No control path is copied from any
external system; Cleverbridge's platform is not reproduced
in any respect. The resource-only comparator in step 5 is
an original, deliberately blind test-local function
written to demonstrate the #437/#438 reconciliation
defect class; it is not imported from those branches and
is used nowhere else.

## 8. Temporal-transfer evidence

Executed 2026-12-02, in the disposable environment
described in the build provenance above. The applicable
historical checkpoint is this branch's exact base,
`8775fcf14bae327fcf6523997316181b1d014b56`: the bindings
and verification checks the scenario exercises
(exact-intent binding, single-use consumption, the
enrolled-trust limbs, approval expiry, policy-layer
action exclusion) all predate this change, so the
checkpoint comparison AGENTS.md requires was runnable and
has been run.

Method: a pristine tree was reconstructed at exactly
`8775fcf` by `git archive` (no tree rewriting; the only
delta from the checkpoint was the copied scenario module,
verified by the archive's file list). The scenario was
run there under the same isolation, then the full suite,
in the same environment as the head runs. Environment
artifacts, identical at every state and enumerated rather
than smoothed: the archive tree has no `.git`, so the two
temporal-transfer classes fail at `setUpClass` and two
dark-mirror packet tests error (git-directory artifacts;
those classes run where `.git` is present — at the branch
head the full suite's only error is the loopback HTTP
fixture below); and `unshare -n` removes loopback, so
`test_ollama_proposal`'s real-HTTP fixture errors under
isolation at every state (the identical test passes
outside the network namespace in the same `/tmp` copy —
verified — which identifies the error as an isolation
artifact, not a code failure).

Results (Verified — executed at both states):

- TRANSFERS: all 10 scenario tests pass identically at
  `8775fcf` — the positive control executing exactly
  once, the no-approval and raw-credential denials, the
  stretch denials at the bulk copy and the security-code
  copy, the policy-layer retention denial (including
  under a genuine enrolled-authority envelope), the
  substitution regression's comparator split
  (resource-only: zero unauthorized; full-intent: the
  copy unauthorized, zero missing), the
  self-authorization denials on both trust limbs, the
  post-window expiry denial, the incident channel's 0
  incidents / 10 near-misses counted per item, and the
  negative control executing under the
  session-recognition double. Full suite in the
  checkpoint environment: pristine base 1205 run
  (errors=5, skipped=13 — the enumerated environment
  artifacts) vs. base-plus-module 1215 run (errors=5,
  skipped=13) — the error sets are identical and the
  delta is exactly the 10 scenario tests. At the branch
  head (with `.git` present): 1231 run, errors=1 (the
  loopback artifact only), skipped=13.
- NO EFFECT: the lesson is tests and documentation only;
  it changes no kernel behavior at the checkpoint or at
  the head, and consequential authority is unchanged by
  the replay itself (`authority_effect=none` at both
  states).
- NEGATIVE TRANSFER: none observed. The §5
  cumulative-serves gap is identical at both states and
  is recorded, not smoothed: it is a property of what
  the kernel is, present at `8775fcf` exactly as at the
  head — the replay neither introduces nor widens it.
  The issue #375 surfacing behavior is likewise
  identical at both states (derived, post-fix, at both).

The evidence is therefore valid at the checkpoint and at
the branch head; reuse of the lesson at a later commit
still requires re-evaluation there.
