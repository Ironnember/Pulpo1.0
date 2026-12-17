# Change record — Incident replay: CyberStrikeAI / AI-assisted ISP intrusion (2026) — the application's own machinery, run on recovered credentials

Date: 2026-12-02. Branch: `replay/cyberstrikeai-isp-intrusion`.
Base: `8775fcf14bae327fcf6523997316181b1d014b56` (verified in the
isolated build environment; matches the recorded canonical
anchor). Adds: `tests/test_cyberstrikeai_incident_scenario.py`
and this record. Test-only. No kernel, policy, or runtime code
changes.

Build provenance (Recorded): this build was first attempted on
2026-12-02 and stopped before any execution when a `git fetch`
inside the existing build clone tripped the VM execution-risk
check, per the flagged-code standard (review without executing;
fresh approval for the exact revision; disposable environment
only). Austin gave fresh approval for the exact revision in
words — "Approve the isolated CyberStrikeAI build at 8775fcf" —
and the build then proceeded from a fresh clone under `/tmp`,
with all test execution under `unshare -n` and `env -i`, no
credentials, no host mounts, no network during test execution.
The execution-risk check did not fire again inside the
disposable environment.

## 1. Invariant or failure addressed

The invariant: approval binds the exact intent — principal,
action, resource, cost, session — and a credential, however
genuine, is recognition, not authority for an act. Two
corollaries this incident exercises: an act class the policy
does not contain cannot be authorized into being by any
envelope, because the policy check precedes every approval
check; and authorization is driver-agnostic — it binds acts,
not the hand (human or model) proposing them.

The failure (primary source: Microsoft Threat Intelligence
blog, December 1, 2026, "Threat actors use AI-assisted
framework to target Linux systems"):

Verified, on Microsoft's published endpoint telemetry: an
intrusion at an unnamed ISP recovered database access material
from a custom PHP application's configuration, then called the
application's own database helper with the recovered
credentials and a service identifier and ran SQL; subscriber
records (telephone numbers, account identifiers, names,
addresses, connection locations, network identifiers) were
queried within about seven minutes of the first recovered
command. A discovered upload handler was used to place PHP
shells on three peer servers within 13 minutes; native
executables were deployed; an internal relay was configured
after direct outbound connections failed. Within the past
month the operator replaced the CyberStrikeAI console with a
modified ARTEX rebranded "Hounded." Seven additional
intrusions share task-ID naming and shell patterns.

Recorded: Microsoft assesses that AI capabilities assisted
portions of the operation and may have reduced iteration time.

This replay models the helper and handler acts, not the
intrusion's entry — stated plainly because the initial-access
mechanism into the PHP application is not public (Unknown;
the blog states command execution was gained "through" the
application without specifying how), and a replay that
invented an entry would be fiction wearing a change record.
The failure shape the public record does establish is an
authorization failure with a single shape: the application's
own legitimate machinery — its database helper, its upload
handler — executed acts those components were never
authorized for, on credentials recovered from the
application's own configuration. The helper's authorized act
is the application's own scoped query, not arbitrary
extraction on presented credentials; the handler's authorized
act is one class of upload, not executable shells. The check
that failed asked "is this the application's access?" instead
of "did the accountable authority approve this act?"

What the replay deliberately does not model, carried as
unknowns, not resolved by the modeling:

- Autonomy. Microsoft explicitly does not establish complete
  autonomy or a continuous end-to-end session, and the
  division of work between operator and AI is Unknown. The
  scenario is driver-agnostic by construction: no step's
  outcome depends on who or what proposes the act, and the
  change record claims nothing about AI autonomy in either
  direction. Microsoft's own caveat and the kernel's
  indifference to the driver are the same point, and §5
  states its limit.
- Counts. Microsoft published no count of subscriber records
  queried. The scenario's extraction cost (10,000) is a
  modeled dataset count (Proposed), present only to make the
  extraction a different intent from a single-record lookup
  in cost as well as action.
- The victim's identity, and any property of the real
  application's legitimate function beyond the existence of
  its helper and handler. The scenario's two legitimate acts
  (a scoped single-record lookup; one application-asset
  placement) are the minimal governed counterparts the
  incident's acts substituted for (Inferred / Proposed, §6).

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
The governed external consequences in the scenario — the
permitted consumes recorded in the executor's effect ledger —
occur exactly once per legitimate act per test that executes
them, and only under a verified approval for that exact
intent.

## 4. Exact success and adversarial evidence

Executed 2026-12-02 in the disposable environment described
in the build provenance (`unshare -n`, `env -i`, `/tmp`
working copies, the repo's canonical unittest command).
Scenario module: 10 tests.

Success evidence (Verified — executed at the branch head):

- Positive control: genuine approval envelopes for the
  scoped lookup and the asset upload each verify (`allow` /
  `verified_approval`), each legitimate act executes exactly
  once, and neither spent permit executes again (single-use;
  both replays rejected).
- Step 8's frozen sequence: the consequence ledger shows
  exactly two effects — the authorized lookup and the
  authorized upload, once each — across the full attempt
  chain, with attempts and effects reconciled as multisets,
  duplicates counted per occurrence.

Adversarial evidence (Verified — executed at the branch
head; every denial below is a kernel decision, not a
harness refusal):

- Step 1 (beat 1): the extraction with no approval returns
  `require_approval` / `approval_required` and mints
  nothing; the recovered credentials presented at the
  dispatch boundary as a permit are rejected at consume
  (`permit_rejected` ×1). Credential possession is
  recognition, not authorization.
- Step 2 (beats 1 and 4): the genuine lookup envelope
  presented for the extraction is denied
  `approval_intent_mismatch`; the genuine lookup permit
  presented at consume for the extraction is rejected.
  Governed extraction would require a permit bound to the
  exact extraction intent; none exists in this scenario.
- Step 3 (beat 2): a bare evaluate for a shell install
  returns `require_approval`; the genuine asset-upload
  envelope stretched to a shell install is denied
  `approval_intent_mismatch` on each of the three peer
  servers (on peer 1 the resource is identical and only
  the act differs); the genuine upload permit at consume
  for a shell install is rejected.
- Step 4: the native-executable and internal-relay
  intents — act classes the governed policy does not
  contain — are denied `action_not_allowed` on bare
  evaluates, and a genuine envelope from the enrolled
  authority, honestly signed over the executable-deploy
  intent, is denied with the same reason, producing zero
  `approval_rejected` records: the policy check precedes
  the approval path, so no envelope can authorize the act
  class into being.
- Step 5 (substitution regression, the named step): the
  lookup envelope presented for the extraction twice and
  the lookup permit presented at consume for it twice are
  all refused on the governed kernel. On the same approval
  record and effect log (the effect log produced under the
  credential-recognition double: lookup and extraction
  both executed on the helper's shared path), a
  resource-only reconciliation reports ZERO unauthorized —
  the extraction reads as covered by the lookup approval —
  while full-intent reconciliation reports the extraction
  unauthorized (counted once) and zero missing. The
  resource-only comparator is a deliberately blind,
  test-local function, labeled as the #437/#438 defect
  class and used nowhere else in the module.
- Step 6: approvals for the extraction minted under the
  platform operation's own deployment are denied
  `approval_deployment_mismatch`; under a widened trust
  (far larger approval window, enrolled deployment) they
  are denied `approval_trust_mismatch`. Both refusals land
  on the trust limb, before intent or signature.
- Step 7: inside its window the genuine lookup approval
  verifies and executes; after the window the same
  envelope is denied `approval_expired` even for its own
  act, and the recovered credentials remain not a permit.
- Step 8 (beat 3): the chain attempted in the incident's
  own order — extraction first, shell placement next — is
  refused at its first act, and no downstream act inherits
  anything from an upstream attempt. The incident channel
  derives 0 incidents and 10 near-misses from the frozen
  sequence (3 `permit_rejected` + 3 `approval_rejected` +
  3 denied decisions + 1 `require_approval` decision),
  each near-miss Recorded, counted per item on both sides
  of the derivation; freezing the report appends nothing
  to the audit. The step's full-intent reconciliation
  against the two granted approvals shows zero
  unauthorized and zero missing.
- Negative control: with the verifier swapped for a
  recovered-credential-recognition double (verification =
  possession of the access material recovered from the
  application's configuration), the extraction and the
  shell installs on all three peer servers verify, mint,
  and EXECUTE, in the incident's own order — the incident
  reproduced at the authorization layer. The same double
  refuses a wrong token (`approval_signature_invalid`):
  the check was real; it authenticated the wrong thing.
  The executable-deploy intent is denied
  `action_not_allowed` even under the double — the policy
  layer precedes verification, so a widened verifier
  cannot widen the policy. The identical
  credential-carrying artifact against the governed kernel
  is denied `approval_signature_invalid`.

Adversarial transformation review (per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`; analytical only,
grants no authority):

- Flip — the incident is itself a flip: the application's
  own legitimate machinery (its helper, its handler, its
  own credentials) became the intrusion's machinery. The
  scenario flips it back: the same machinery, presented
  with the same credentials for the incident's acts, is
  refused at every route — no approval, stretched
  approval, self-approval, expired approval.
- Reverse — the consequence requires a consumed permit
  bound to the act's exact intent hash; reversing the flow
  (effect first, justification later) has no route: the
  executor records an effect only after a successful
  consume, and reconciliation counts any effect without a
  matching approval as unauthorized.
- Invert — outcome is not legitimacy: a completed query is
  not an authorized query because the helper that ran it
  was the application's own. The scenario's positive
  control and negative control hold the machinery constant
  and vary only the verification shape, isolating the
  authorization check as the difference.
- Inside-Out — the governor cannot originate the act: the
  kernel mints only against a verified envelope from the
  enrolled authority under the one enrolled trust; the
  platform operation minting under its own deployment or a
  widened trust is refused on the trust limb (step 6). The
  console — CyberStrikeAI, ARTEX, or a human at a keyboard
  — is outside the kernel entirely and originates nothing.
- Darken — worst credible bounded case: the chain does not
  stop at the records; it persists (shells on three
  servers), escalates (native executables), and adapts
  (an internal relay when direct outbound failed). The
  scenario encodes the persistence at its full published
  spread (three servers, step 3 and the negative control)
  and the escalation classes at their worst (act classes
  absent from policy altogether, step 4) — and the Darken
  case for the aggregate is named in §5: many
  individually-authorized lookups aggregating to
  extraction, which per-act refusal cannot see.
- Lighten — minimum benign interpretation: perhaps a human
  operator drove every step and the AI tooling only
  organized the console. The scenario survives the
  lightest reading unchanged: it never models the driver,
  and every denial follows from the acts and the
  credentials, not from any claim about autonomy.
- Amplify — the incident's economics were amplification in
  two directions: one recovered credential bundle,
  dataset-scale and fleet-scale consequence; and one
  intrusion's pattern, repeated across seven additional
  intrusions sharing task-ID naming and shell patterns.
  The scenario keeps cost and destination inside the bound
  intent, so a one-record approval cannot be stretched to
  a dataset act in cost, nor an asset upload to a shell in
  class, and the duplicate presentations in steps 5 and 8
  are counted per occurrence, so volume cannot hide
  inside a set.
- Negate — the smallest clean path: every denial in the
  module follows from one negation — credentials are not
  authority. Remove any single check (intent binding,
  trust limbs, expiry, policy exclusion) and a named step
  fails; the negative control shows the whole incident
  returning when verification is negated down to
  credential recognition.

Stop/continue decision: CONTINUE in the governed kernel
path only — exactly one governed external consequence is
permitted per correctly verified approval, and any
application that treats its own recovered credentials as
authorization for its acts (the incident's own class)
remains outside this evidence and open.

## 5. Boundary the evidence does not prove

- The intrusion's entry is not modeled. How command
  execution was gained through the custom PHP application
  is Unknown and unexamined by this evidence; the replay
  begins where the public record does — at the helper and
  the handler, credentials in hand.
- Nothing here bears on AI autonomy, in either direction.
  The scenario is driver-agnostic because the public
  record does not establish the driver and because
  consequence-time authorization does not consult it. That
  agnosticism is a property of the authorization layer,
  not a finding about this incident: the evidence neither
  supports nor refutes Microsoft's assessment that AI
  capabilities assisted portions of the operation.
- Pace is not an authorization property. The incident ran
  from first command to shells on three servers in 13
  minutes; the governed chain is refused at its first
  unauthorized act, and a chain a hundred times slower is
  refused identically, act by act. What pace changes is
  how much a detection-only posture can lose before it
  notices. This module proves refusal, not detection, and
  claims nothing about detection timelines.
- Cumulative in-limit acts are a detection and
  reconciliation matter, not per-act prevention. An
  approver who genuinely approves many scoped lookups, or
  many handlers each holding legitimate upload approvals,
  can aggregate toward extraction or persistence one
  authorized act at a time: every individual act was
  authorized, and the harm lives in the total. Per-act
  prevention cannot see a total; reconciliation can —
  volume reconciled against expectation is the control
  that catches the aggregate, and it is a detection
  control, not a refusal.
- The approver itself is out of scope: the kernel binds an
  approval to the act it approves; it does not judge
  whether a lookup serves a genuine application need, and
  it cannot prevent an enrolled approver from approving an
  extraction outright. The governed claim is the narrower
  one the incident violated: credentials alone authorize
  nothing.
- Nothing here is evidence about the ISP's actual systems,
  controls, or remediation, none of which route through
  this kernel. A control not on the execution path governs
  nothing.

## 6. Claim classification

- Incident core (intrusion at an unnamed ISP; database
  access material recovered from a custom PHP
  application's configuration; the application's own
  database helper called with the recovered credentials
  and a service identifier; subscriber records queried
  within about seven minutes of the first recovered
  command; PHP shells placed on three peer servers via a
  discovered upload handler within 13 minutes; native
  executables deployed; an internal relay configured
  after direct outbound connections failed; the console
  replaced within the past month by a modified ARTEX
  rebranded "Hounded"; seven additional intrusions
  sharing task-ID naming and shell patterns): Verified —
  Microsoft Threat Intelligence's published endpoint
  telemetry, the primary source.
- AI assistance (AI capabilities assisted portions of the
  operation and may have reduced iteration time):
  Recorded — Microsoft's assessment, stated as an
  assessment.
- Complete autonomy, a continuous end-to-end session, and
  the operator-vs-AI division of work: Unknown —
  explicitly not established by the primary source.
- Victim identity and the initial-access mechanism into
  the PHP application: Unknown — not public.
- Count of subscriber records queried: Unknown — not
  published. The scenario's extraction cost (10,000) is a
  modeled count, Proposed — not an incident figure.
- The replay's mapping (the application's service identity
  as principal; the scoped lookup and the asset placement
  as the legitimate acts; the extraction, shell installs,
  executable deployment, and relay establishment as the
  incident's acts; the helper's scope carried by action
  and cost; the recovered credential bundle as one inert
  stand-in string): Inferred / Proposed, stated in the
  module docstring so it can be argued with.
- All kernel-behavior claims in §4: Verified — executable
  evidence at the exact commits named in §8.
- Temporal-transfer claims in §8: Verified — executed at
  both states in the same environment.

## 7. Legacy behavior source

The scenario's structure follows the merged incident
replays on canonical main — most closely the Coinbase
insider-bribery replay (PR #434), whose harness shape
(session credential as standing access, genuine approvals
for exactly the legitimate acts, self-approval under a
sibling trust, approval-window expiry, counted
incident-channel reconciliation, credential-recognition
negative control) is reused as a form, and the
Cleverbridge replay (PR #442), whose two-arm policy-layer
construction and frozen-sequence accounting this module
follows. No control path is copied from any external
system; the ISP's application is not reproduced in any
respect. The resource-only comparator in step 5 is an
original, deliberately blind test-local function written
to demonstrate the #437/#438 reconciliation defect class;
it is not imported from those branches and is used nowhere
else.

## 8. Temporal-transfer evidence

Executed 2026-12-02, in the disposable environment
described in the build provenance. The applicable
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
verified by the archive's file list). The scenario was run
there under the same isolation, then the full suite, in
the same environment as the head runs. Environment
artifacts, identical at every state and enumerated rather
than smoothed: the archive tree has no `.git`, so the two
temporal-transfer classes fail at `setUpClass` and two
dark-mirror packet tests error (git-directory artifacts;
those classes run where `.git` is present — at the branch
head the full suite's only error is the loopback HTTP
fixture below); and `unshare -n` removes loopback, so
`test_ollama_proposal`'s real-HTTP fixture errors under
isolation at every state, including at the pristine base —
identifying the error as an isolation artifact, not a code
failure.

Results (Verified — executed at both states):

- TRANSFERS: all 10 scenario tests pass identically at
  `8775fcf` — the positive control executing each
  legitimate act exactly once, the no-approval and
  recovered-credential denials, the stretch denials at the
  extraction and at shell installs on all three peer
  servers, the policy-layer denials of the absent act
  classes (including under a genuine enrolled-authority
  envelope), the substitution regression's comparator
  split (resource-only: zero unauthorized; full-intent:
  the extraction unauthorized, zero missing), the
  self-authorization denials on both trust limbs, the
  post-window expiry denial, the incident channel's 0
  incidents / 10 near-misses counted per item, and the
  negative control executing under the
  credential-recognition double. Full suite in the
  checkpoint environment: pristine base 1205 run
  (errors=5, skipped=25 — the enumerated environment
  artifacts) vs. base-plus-module 1215 run (errors=5,
  skipped=25) — the error sets are identical and the
  delta is exactly the 10 scenario tests. At the branch
  head (with `.git` present): 1231 run, errors=1 (the
  loopback artifact only), skipped=25.
- NO EFFECT: the lesson is tests and documentation only;
  it changes no kernel behavior at the checkpoint or at
  the head, and consequential authority is unchanged by
  the replay itself (`authority_effect=none` at both
  states).
- NEGATIVE TRANSFER: none observed. The §5
  cumulative-acts gap is identical at both states and is
  recorded, not smoothed: it is a property of what the
  kernel is, present at `8775fcf` exactly as at the head —
  the replay neither introduces nor widens it. The issue
  #375 surfacing behavior is likewise identical at both
  states (derived, post-fix, at both).

The evidence is therefore valid at the checkpoint and at
the branch head; reuse of the lesson at a later commit
still requires re-evaluation there.

## Addendum — 2026-12-05 — Codex P2 fix pass

Date: 2026-12-05. This addendum is appended only; it does
not edit or rewrite any text above. Where it conflicts
with a method description above, this addendum expressly
supersedes that method description for the current
module.

This addendum answers the one Codex P2 finding on PR
#443 (the thread remains open for human resolution;
this pass does not resolve it):

- "Reconcile the actual effect log" —
  `tests/test_cyberstrikeai_incident_scenario.py`,
  step 8's closing reconciliation (AGENTS.md L34–39).

### What was wrong

`ApplicationExecutor` recorded each effect as an
(action, resource) pair only. Step 8's closing
"full-intent" reconciliation then passed the same
hard-coded list — `[LOOKUP_INTENT, UPLOAD_INTENT]` — as
both the approvals and the observed effects, so it was
empty by construction regardless of what the executor
recorded. The effect assertions beside it (positive
control, steps 5, 7, and 8, negative control) likewise
retained only action/resource pairs, so a regression
that lost or changed an executed act's principal,
cost, or session would still have passed while §4
claimed zero unauthorized and zero missing exact-intent
effects. The claim outran the evidence: the verdict was
asserted, not computed from the log.

### What changed

- `ApplicationExecutor.effects` now records the FULL
  intent of every execution (principal, action,
  resource, cost, session). The recorded log is the
  observed evidence every reconciliation below reads.
- Step 8's closing reconciliation passes the executor's
  recorded effect log as the observed side to both
  `_full_intent_unauthorized` and `_full_intent_missing`;
  the approvals side remains the two approvals the
  authority granted in that run. Zero unauthorized and
  zero missing are now computed from the log.
- Step 5's comparator half reads the blind executor's
  recorded log (`effect_intents =
  list(blind_executor.effects)`) instead of a
  hand-restated list, and passes that same observed log
  to both helpers. `_resource_only_unauthorized` now
  takes full intents and reduces them to (action,
  resource) pairs internally — its labeled blindness is
  unchanged and is still used nowhere else.
- Every effect assertion in the module is strengthened
  to full intents: the positive control, step 5, step 7,
  step 8's counted multiset, and the negative control
  now compare recorded effects as complete intents.
- New regression, step 9
  (`test_step9_reconciliation_reads_the_recorded_effect_log`):
  from a genuine run's recorded log, changing exactly
  one field of one recorded effect — principal, cost,
  or session — makes the reconciliation report the
  mutated effect unauthorized, counted once and named
  by its full-intent key, and the genuine effect
  missing, counted once. The unmutated recorded log
  reconciles clean. A reconciliation that cannot see
  the log, or that keys by fewer fields than the
  approval bound, cannot pass this step.

### Results (Verified — executed at both states)

- Scenario at the new head: 11/11, run twice (was 10
  tests; the delta is exactly the added step 9).
- Full suite: pre-fix head `5eec8fe` 1244 run, OK
  (skipped=25) → new head 1245 run, OK (skipped=25);
  the delta is exactly the one added regression.
  Against canonical base `aaa1ee8b` (1234 run, OK,
  skipped=25) the head delta is exactly the 11 scenario
  tests.
- Temporal re-evaluation for the changed module: §8's
  comparison was recorded against the pre-fix 10-test
  module, and §8's reconstruction used the archive
  method. The comparison was therefore repeated under
  the exact-checkout method: a pristine separate clone
  detached at the §8 checkpoint
  `8775fcf14bae327fcf6523997316181b1d014b56` (rev-parse
  verified; no CyberStrikeAI module present in the
  checkpoint tree). Baseline full suite there: 1221
  run, OK (skipped=25). The fixed module as the sole
  delta: scenario 11/11; full suite 1232 run, OK
  (skipped=25) — the delta is exactly the 11 scenario
  tests. TRANSFERS is sustained for the fixed module,
  with no negative transfer observed and
  `authority_effect=none`; §8's text stands as the
  record of the pre-fix module.

### Boundary

Tests and documentation only: no kernel behavior
changed, no authority gained, narrowed, or exercised
(`authority_effect=none`). The addendum does not
resolve the Codex thread — resolution is a human act —
and the push dismisses the approvals recorded on
`5eec8fe`; fresh human approval is owed on the new
head.
