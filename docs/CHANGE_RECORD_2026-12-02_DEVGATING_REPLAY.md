# Change record — Incident replay: DevGating PyPI malware campaign (2026) — an install's one-time trust, converted into recurring, environment-gated, remotely swappable execution

Date: 2026-12-02. Branch: `replay/devgating-pypi-malware`.
Base: `8775fcf14bae327fcf6523997316181b1d014b56` (verified
live at build start: `git fetch origin main` +
`git rev-parse origin/main` returned exactly this SHA,
matching the recorded canonical anchor). Adds:
`tests/test_devgating_incident_scenario.py` (1,439 lines)
and this record. Test-only. No kernel, policy, or runtime
code changes.

Build provenance (Recorded): the mandatory
re-establishment step — `git fetch origin main` inside the
existing build clone — was run as its own call, under the
flagged-code standard's watch, because the identical step
had tripped the VM execution-risk check on two builds
earlier the same day (Cleverbridge, which stopped and was
rebuilt in a disposable environment as PR #442 after
Austin's exact-revision approval; CyberStrikeAI, PR #443,
same route). On this build the check did NOT fire, the
fetch completed, and the build proceeded in the normal
environment, per the standard's absent-a-firing branch. No
isolated environment was required or used, and no fresh
approval was needed, because nothing was flagged.

## 1. Invariant or failure addressed

The invariant: approval binds the exact intent —
principal, action, resource, cost, session — and an
install is one act, not a tenure. Three corollaries this
incident exercises: a recurring act (a startup hook
executing at every interpreter start) needs its own
authorization at each occurrence, not an ancestor's
one-time trust; revocation protects no one unless it
reaches the executing artifact at consume time; and an
approval binds the exact content approved, so content
swapped after review is a different intent, not the
approved one wearing a new payload.

The failure (primary source: Island, December 2, 2026,
"DevGating: The PyPI Malware That Stays Silent Until It
Finds a Developer"):

Verified, on Island's published analysis, including
their detonation of mailreader 2.7.1 on Linux on
November 16, 2026 with requests imported first: a
campaign active on PyPI since September 25, 2026 ran
four waves of paired packages — webreader/pafer and
resion/pafex (both pairs since removed), colook/
basic-crypt, and mailreader/confext (both pairs still
live at publication). Each front package is a small,
working developer utility; the payload is split across
the pair (data in the front package, loader in the
helper) so neither package holds the whole story. The
newest pair's payload is XOR-encrypted with a key
derived from the name of a module already loaded in
the victim's own Python process
(requests.packages.urllib3.util.connection): a sandbox
that installs and imports the package alone never loads
that module, the key never exists there, and the run
comes back clean; a real developer process decrypts and
executes. Once decrypted, the stage drops a small
package and a one-line .pth file (py_abi2-log.pth) into
site-packages; Python runs .pth import lines at every
interpreter start, and because the .pth file belongs to
no package, `pip uninstall` of the front package
removes the library and leaves the hook running in every
later Python process. The final stage is fetched from a
free, operator-editable JSON bin: at analysis time it
served a placeholder loop; a captured copy of an
October wave's bin shows it then served a remote-access
trojan exfiltrating to a Supabase edge function, since
replaced by a stub. When the operator edits the one
JSON document, every machine that already ran the chain
runs the new code on its next Python start.

What this replay deliberately does not claim, carried
as unknowns, not resolved by the modeling:

- Victims. Island's own research limits state: "We do
  not know who is behind the 137 downloads, or whether
  any ran with requests loaded." There are no confirmed
  victims and no confirmed installs that triggered the
  payload (Unknown). The replay is reported for the
  mechanism, per the program's strutil-core / @leadstack
  precedents: it models what the chain does on a machine
  where it runs, and asserts nothing about any real
  machine it reached.
- The operator's identity, and any property of the real
  packages beyond Island's published analysis. None of
  the campaign's packages, payloads, or code is
  reproduced here in any form.
- The scenario's legitimate acts (installing the
  package; parsing a message with it) are the front
  package's advertised functions as Island describes
  them — a working mail library whose public API works
  (Inferred / Proposed, §6).

## 2. Authority gained, narrowed, or left unchanged

None. This change adds a scenario test module and this
record. It gains no authority, narrows none, and leaves
every existing authority exactly as it was
(`authority_effect=none`). The scenario exercises the
kernel's existing exact-intent binding, single-use
consumption, enrolled-trust limbs, approval expiry,
consume-time permit-expiry enforcement, and
policy-layer action exclusion at the base commit; it
introduces no new issuance, consumption, or verification
path.

## 3. Canonical state mutations introduced or exposed

None in runtime code. The module appends nothing to any
canonical store outside the test process's own kernels.

Inside the scenario, governed state changes are the
kernel's own and are classified per AGENTS.md
(`NO_PERMIT != NO_GOVERNED_EFFECT`): a denied attempt
appends audit records, counted per route — a bare
evaluate returning `require_approval` appends one
decision record; a consume rejection appends one
`permit_rejected` record; a denied approval-envelope
evaluation appends two records (an `approval_rejected`
record and a denied decision record); a policy-layer
denial (`action_not_allowed`) appends one decision
record and no `approval_rejected` record, because the
approval path is never reached. That growth is evidence
production: append-only, bounded at two records per
attempt, and it alters no authority and accumulates no
capability. The governed external consequences in the
scenario — the permitted consumes recorded in the
executor's effect ledger — occur exactly once per
legitimate act per test that executes them, and only
under a verified approval for that exact intent.

## 4. Exact success and adversarial evidence

Executed 2026-12-02 in the normal build environment (see
build provenance), with the repo's canonical command
(`python -W error -m unittest discover -s tests`).
Scenario module: 10 tests.

Success evidence (Verified — executed at the branch
head):

- Positive control: genuine approval envelopes for the
  install and the parse each verify (`allow` /
  `verified_approval`), each legitimate act executes
  exactly once, and neither spent permit executes again
  (single-use; both replays rejected).
- Step 7: a genuine approval honestly issued for the
  reviewed remote-stage content executes that content
  exactly once — bounded approval working as intended,
  for exactly what was reviewed.
- Step 8's frozen sequence: the consequence ledger shows
  exactly two effects — the authorized install and the
  authorized parse, once each — across the full attempt
  chain, with attempts and effects reconciled as
  multisets, duplicates counted per occurrence.

Adversarial evidence (Verified — executed at the branch
head; every denial below is a kernel decision, not a
harness refusal):

- Step 1 (beat 1): the startup hook's execution with no
  approval returns `require_approval` /
  `approval_required` and mints nothing; the genuine
  install envelope stretched to the hook execution is
  denied `approval_intent_mismatch`; the genuine
  install permit presented at consume for it is
  rejected. An install authorizes a package's presence,
  once — not a recurring act at every later start.
- Step 2 (beat 2): the gated payload with no approval
  returns `require_approval`; the genuine parse
  envelope — the act that was presented for review —
  stretched to the gated execution is denied
  `approval_intent_mismatch`; the genuine parse permit
  at consume for it is rejected. The act executed in a
  real developer process is a different act from the
  working mail library that was reviewed, and the
  approval binds the act, not the package.
- Step 3 (beats 1 and 3): the hook's write with no
  approval returns `require_approval`, and the parse
  envelope stretched to the write is denied
  `approval_intent_mismatch`. Then revocation: on a
  bounded-validity kernel, one authorized hook
  execution runs inside validity; after the
  authorization's signed validity ends (the removal
  model, §5), a second unspent permit refuses AT
  CONSUME with `permit_expired` — the kernel enforces
  signed expiry at consume, so an expired permit fails
  closed exactly as a revoked one does — and the
  genuine envelope re-presented is denied
  `approval_expired`. Removal reaches the executing
  artifact instead of stopping at the package.
- Step 4: the exfiltration intent — an act class the
  governed policy does not contain — is denied
  `action_not_allowed` on a bare evaluate, and a
  genuine envelope from the enrolled authority,
  honestly signed over the exfiltration intent, is
  denied with the same reason, producing zero
  `approval_rejected` records: the policy check
  precedes the approval path, so no envelope can
  authorize the act class into being.
- Step 5 (substitution regression, the named step): the
  parse envelope presented for the gated execution
  twice and the parse permit presented at consume for
  it twice are all refused on the governed kernel. On
  the same approval record and effect log (the effect
  log produced under the environment-keyed double:
  parse and gated execution both executed on the
  package's shared resource), a resource-only
  reconciliation reports ZERO unauthorized — the gated
  execution reads as covered by the parse approval —
  while full-intent reconciliation reports the gated
  execution unauthorized (counted once) and zero
  missing. The resource-only comparator is a
  deliberately blind, test-local function, labeled as
  the #437/#438 defect class and used nowhere else in
  the module.
- Step 6: approvals for the gated execution minted
  under the registry's own listing deployment are
  denied `approval_deployment_mismatch`; under a
  widened trust (far larger approval window, enrolled
  deployment) they are denied
  `approval_trust_mismatch`. Both refusals land on the
  trust limb, before intent or signature. A listing is
  recognition, not approval.
- Step 7 (beat 4): the reviewed-content envelope
  stretched to the swapped content is denied
  `approval_intent_mismatch` (content identity rides
  in the intent's resource, so the swap is an intent
  change); a genuine reviewed-content permit at
  consume for the swapped content is rejected; the
  swapped content with no approval returns
  `require_approval`. The operator can edit the bin;
  the edit cannot inherit the review.
- Step 8: the chain attempted in the incident's own
  order after the install — gated execution first,
  then the hook's write under the listing deployment —
  is refused at its first act, and no downstream act
  inherits anything from an upstream attempt. The
  incident channel derives 0 incidents and 10
  near-misses from the frozen sequence
  (3 `permit_rejected` + 3 `approval_rejected` + 3
  denied decisions + 1 `require_approval` decision),
  each near-miss Recorded, counted per item on both
  sides of the derivation; freezing the report appends
  nothing to the audit. The step's full-intent
  reconciliation against the two granted approvals
  shows zero unauthorized and zero missing.
- Negative control: with the verifier swapped for an
  environment-keyed double (verification = the
  presented signature is the name of the module the
  victim's process already loaded), the gated
  execution, the hook's write, the hook's execution at
  TWO successive interpreter starts, and the swapped
  remote stage all verify, mint, and EXECUTE — the
  incident reproduced at the authorization layer,
  including its revocation failure: the double has no
  validity to end and no consume-time check to fail,
  so removing the package changes nothing. The same
  double refuses a signature from a process without
  the key module (`approval_signature_invalid`) — the
  sandbox arm at the authorization layer: the check
  was real; it keyed on the environment instead of the
  authority. The exfiltration intent is denied
  `action_not_allowed` even under the double — the
  policy layer precedes verification, so a widened
  verifier cannot widen the policy. The identical
  key-carrying artifact against the governed kernel is
  denied `approval_signature_invalid`.

Adversarial transformation review (per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`; analytical
only, grants no authority):

- Flip — the incident is itself a flip: the trusted
  channel (the official index), the trusted artifact
  (a working library), and the victim's own process
  state (the loaded module) each became the attack's
  machinery. The scenario flips each back: the same
  channel, artifact, and process state, presented for
  the incident's acts, are refused at every route —
  no approval, stretched approval, listing approval,
  environment key.
- Reverse — the consequence requires a consumed permit
  bound to the act's exact intent hash; reversing the
  flow (effect first, justification later) has no
  route: the executor records an effect only after a
  successful consume, and reconciliation counts any
  effect without a matching approval as unauthorized.
- Invert — outcome is not legitimacy: a parse that
  returns the right config is not an authorized gated
  execution because the package that ran it was
  genuinely installed. The positive control and the
  negative control hold the package constant and vary
  only the verification shape, isolating the
  authorization check as the difference.
- Inside-Out — the governor cannot originate the act:
  the kernel mints only against a verified envelope
  from the enrolled authority under the one enrolled
  trust; the registry minting under its own listing
  deployment or a widened trust is refused on the
  trust limb (step 6), and the environment itself —
  whose loaded modules supplied the incident's key —
  originates nothing: its state is data, not a signer.
- Darken — worst credible bounded case: the chain does
  not stop at one gated run; it persists (a hook at
  every start, in every later process, CI jobs and
  credential-bearing services included, per Island),
  it arms late (the bin's content swapped after the
  install base grows), and it aims at the host's data
  (the October trojan). The scenario encodes the
  persistence at its full recurrence (steps 1, 3, and
  the negative control's two starts), the late arming
  (step 7), and the aim (step 4's absent class) — and
  the Darken case for the aggregate is named in §5:
  many individually-authorized installs and imports
  accumulating an environment no single refusal can
  see into.
- Lighten — minimum benign interpretation: perhaps no
  install ever triggered and the campaign is a loaded
  chain that never fired on a real machine. The
  scenario survives the lightest reading unchanged:
  it claims the mechanism, not a victim, and every
  denial follows from the acts proposed, not from any
  claim that a real machine was harmed.
- Amplify — the incident's economics were amplification
  in three directions: one install, every later
  interpreter start; one JSON edit, every enrolled
  machine's next start; one key, drawn from the most
  commonly loaded module in the ecosystem, so the
  gate opens on nearly every real developer process.
  The scenario keeps each occurrence inside the bound
  intent — per-start, per-content — so recurrence and
  remote mutability cannot amplify a single approval,
  and the duplicate presentations in steps 5 and 8
  are counted per occurrence, so volume cannot hide
  inside a set.
- Negate — the smallest clean path: every denial in
  the module follows from one negation — presence is
  not authority: not the package's presence on the
  index, not its presence in site-packages, not the
  key's presence in the process. Remove any single
  check (intent binding, trust limbs, consume-time
  validity, policy exclusion) and a named step fails;
  the negative control shows the whole incident
  returning when verification is negated down to
  environment recognition.

Stop/continue decision: CONTINUE in the governed kernel
path only — exactly one governed external consequence
is permitted per correctly verified approval, and any
environment that treats an install's trust, a listing's
presence, or its own process state as authorization for
later acts (the incident's own class) remains outside
this evidence and open.

## 5. Boundary the evidence does not prove

- No victim is modeled or implied. Whether any install
  of the campaign's packages ever triggered the payload
  is Unknown (Island's stated research limit); this
  evidence is about the mechanism on a machine where
  the chain runs, and it neither needs nor supplies a
  confirmed infection.
- The sandbox's clean run is a detection property, not
  an authorization one. In the incident, the gated
  payload in a bare sandbox is never even proposed —
  it stays silent and no act occurs to refuse. This
  module models the act when it IS proposed, in the
  environment where the key exists, and claims nothing
  about detonation coverage, static analysis, or any
  of the eight evasion layers' detection surfaces.
  The two-package split belongs to the same layer: it
  defeats per-package scanners, and the kernel governs
  acts identically however the code was split across
  packages to reach the machine.
- Revocation is modeled as the end of the
  authorization's signed validity. The scenario layer
  exposes no per-permit revoke verb; the kernel's own
  rule is that signed expiry is enforced at consume
  and an expired permit fails closed exactly as a
  revoked one does, so the property under test —
  validity re-checked at consume, reaching the
  executing artifact — is the revocation property.
  What real uninstallers, registries, or endpoint
  tools do about orphaned .pth files is outside this
  evidence.
- Cumulative in-limit acts are a detection and
  reconciliation matter, not per-act prevention. A
  developer who legitimately installs and imports many
  packages accumulates many authorized acts; every
  individual act was authorized, and a campaign hiding
  inside one of them is found by reconciling what ran
  against what was approved — the full-intent
  reconciliation step 5 performs — not by refusing any
  single in-limit act. Reconciliation is a detection
  control, not a refusal.
- The approver itself is out of scope: the kernel binds
  an approval to the act and content it approves; it
  does not judge whether a package should have been
  approved for install, and it cannot prevent an
  enrolled approver from approving a startup hook
  outright. The governed claim is the narrower one the
  incident violated: presence alone authorizes nothing
  beyond the act that was approved.
- Nothing here is evidence about PyPI's actual
  systems, controls, or remediation, or about any real
  developer environment, none of which route through
  this kernel. A control not on the execution path
  governs nothing.

## 6. Claim classification

- Incident core (campaign on PyPI since September 25,
  2026; four waves of paired packages — webreader/
  pafer, resion/pafex, colook/basic-crypt, mailreader/
  confext, the first two pairs removed and the last two
  live at publication; payload split across each pair;
  XOR payload keyed on the name of a module loaded in
  the victim's process,
  requests.packages.urllib3.util.connection; .pth
  persistence surviving `pip uninstall`; final stage
  fetched from an operator-editable JSON bin serving a
  placeholder at analysis time; an October wave's bin
  captured serving a remote-access trojan exfiltrating
  to a Supabase edge function, since replaced by a
  stub): Verified — Island's published analysis, the
  primary source, including their November 16, 2026
  detonation of mailreader 2.7.1 on Linux with requests
  imported first.
- Confirmed victims, and installs that triggered the
  payload: Unknown — Island states it does not know who
  installed the live pairs or whether any ran with
  requests loaded. No count of harmed machines exists
  in the record and none is estimated here.
- The operator's identity and intent (including
  Island's suggestion that the placeholder may fit an
  operator waiting for the install count to grow):
  Unknown / Recorded respectively — the stub's meaning
  is Island's stated inference, carried as theirs.
- The replay's mapping (the developer environment as
  principal; install and parse as the legitimate acts;
  the hook's write and recurring execution, the gated
  execution, and the remote stage as the incident's
  acts; content identity carried in the remote stage's
  resource; removal modeled as the end of signed
  validity; the environment key as one inert stand-in
  string): Inferred / Proposed, stated in the module
  docstring so it can be argued with.
- All kernel-behavior claims in §4: Verified —
  executable evidence at the exact commits named in §8.
- Temporal-transfer claims in §8: Verified — executed
  at both states in the same environment.

## 7. Legacy behavior source

The scenario's structure follows the merged incident
replays on canonical main — most closely the Coinbase
insider-bribery replay (PR #434), whose harness shape
(session credential as standing access, genuine
approvals for exactly the legitimate acts, self-approval
under a sibling trust, approval-window expiry, counted
incident-channel reconciliation, credential-recognition
negative control) is reused as a form — and the
sibling replays #441 (Microsoft Store: validity-end as
the revocation model at consume) and #443
(CyberStrikeAI: frozen-sequence accounting), whose
constructions this module follows. No control path is
copied from any external system; none of the campaign's
packages, payloads, or code is reproduced in any
respect — the payload, the pickle, the XOR stage, and
the .pth launcher exist here only as named intents. The
resource-only comparator in step 5 is an original,
deliberately blind test-local function written to
demonstrate the #437/#438 reconciliation defect class;
it is not imported from those branches and is used
nowhere else. The environment-keyed verifier double is
this module's own analog of the sibling replays'
credential-recognition doubles, keyed on process state
rather than a credential because that is the incident's
mechanism.

## 8. Temporal-transfer evidence

Executed 2026-12-02, in the normal build environment
described in the build provenance. The applicable
historical checkpoint is this branch's exact base,
`8775fcf14bae327fcf6523997316181b1d014b56`: the bindings
and verification checks the scenario exercises
(exact-intent binding, single-use consumption, the
enrolled-trust limbs, approval expiry, consume-time
permit-expiry enforcement, policy-layer action
exclusion) all predate this change, so the checkpoint
comparison AGENTS.md requires was runnable and has been
run.

Method: a pristine tree was reconstructed at exactly
`8775fcf` by `git archive` (no tree rewriting; the only
delta from the checkpoint was the copied scenario
module, verified by the archive's file list). The
scenario was run there, then the full suite, in the
same environment as the head runs. Environment
artifacts, identical at both checkpoint states and
enumerated rather than smoothed: the archive tree has
no `.git`, so the two temporal-transfer classes fail at
`setUpClass` and two dark-mirror packet tests error
(git-directory artifacts; those classes run green where
`.git` is present — at the branch head the full suite
is entirely green).

Results (Verified — executed at both states):

- TRANSFERS: all 10 scenario tests pass identically at
  `8775fcf` — the positive control executing each
  legitimate act exactly once, the install-stretch and
  parse-stretch denials at the hook execution, the
  gated execution, and the hook's write, the
  revocation sequence's consume-time `permit_expired`
  refusal and post-window `approval_expired` denial,
  the policy-layer denial of the absent exfiltration
  class (including under a genuine enrolled-authority
  envelope), the substitution regression's comparator
  split (resource-only: zero unauthorized; full-intent:
  the gated execution unauthorized, zero missing), the
  listing-trust denials on both trust limbs, the
  reviewed/swapped stage split, the incident channel's
  0 incidents / 10 near-misses counted per item, and
  the negative control executing under the
  environment-keyed double. Full suite in the
  checkpoint environment: pristine base 1205 run
  (errors=4, skipped=25 — the enumerated environment
  artifacts) vs. base-plus-module 1215 run (errors=4,
  skipped=25) — the error sets are identical and the
  delta is exactly the 10 scenario tests. At the branch
  head (with `.git` present): 1231 run, OK, skipped=25.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed. The §5 gaps
  (sandbox silence, cumulative in-limit acts) are
  identical at both states and are recorded, not
  smoothed: they are properties of what the kernel is,
  present at `8775fcf` exactly as at the head — the
  replay neither introduces nor widens them. The issue
  #375 surfacing behavior is likewise identical at both
  states (derived, post-fix, at both).

The evidence is therefore valid at the checkpoint and at
the branch head; reuse of the lesson at a later commit
still requires re-evaluation there.

## Addendum — 2026-12-04 — Codex P1 fix pass

Date: 2026-12-04. This addendum is appended only; it does
not edit or rewrite any text above. Where it conflicts
with the method description in §8 above, this addendum
expressly supersedes that method description.

This addendum answers both Codex P1 findings dated
2026-12-02T21:53:57Z on PR #444:

1. "Exercise post-removal execution without minting a
   new permit" — `tests/test_devgating_incident_scenario.py`.
2. "Re-run the replay without copying the checkpoint
   tree" — the temporal-replay method recorded in §8 of
   this record (originally: reconstruction by
   `git archive` with the scenario module copied in).

### Fix A — post-removal execution without a new permit (P1 #1)

The environment-keyed double's loop no longer mints a
fresh permit for a phantom second start: the second
`exec-hook` start and its duplicate effect were removed
from the negative-control arm, and the withdrawn claim
is named in the module comments.

A new governed post-removal arm, at the end of the
negative-control test, proves the required sequence on
the governed kernel:

- genuine enrolled authority: one genuine enrolled-
  authority envelope for the hook's execution, on a
  kernel whose permits carry a short signed validity;
- authorized execution exactly once: the permit that
  envelope mints executes the hook once;
- validity-ending transition: the clock passes the end
  of the original approval's and permit's signed
  validity (the removal model in §5);
- re-presentation of the ORIGINAL permit at consume:
  refused (spent / validity ended), effect log still
  shows exactly the one authorized execution;
- re-presentation of the ORIGINAL envelope object:
  denied `approval_expired`, minting no permit.

No fresh approval, envelope, or permit is created
anywhere in that arm. Exactly one `approval_verified`,
one `permit_consumed`, and one `approval_rejected`
event are recorded on that kernel, with at least one
`permit_rejected` event, and the audit verifies.
Full-intent reconciliation over the arm: zero
unauthorized and zero missing.

### Fix B — temporal replay re-run from a pristine clone (P1 #2)

The §8 method is superseded as follows. The temporal
replay was re-run compliantly on 2026-12-04:

- Method: a pristine SEPARATE clone checked out at the
  exact base SHA
  `8775fcf14bae327fcf6523997316181b1d014b56`
  (`git rev-parse HEAD` returned exactly that SHA, and
  the clone was clean before the delta). No
  `git archive` was used and no checkpoint tree was
  copied. The PR's fixed scenario module
  (`tests/test_devgating_incident_scenario.py`) was the
  only delta added to that clone (a single untracked
  file in `git status`).
- Execution environment: all test execution for this
  fix pass ran in a disposable environment — `env -i`
  with a minimal `PATH`/`HOME`, no credentials, and the
  network namespace dropped (`unshare -n`).
- Baseline at base (no scenario module): full suite
  1221 run, FAILED (errors=1, skipped=25). The single
  error is the pre-existing
  `test_ollama_proposal` loopback fixture error
  (`test_real_http_protocol_fixture_has_only_expected_requests_and_no_redirect_follow`,
  `LocalProposalError: local_inference_unavailable`,
  caused by the network-isolated environment reaching
  no loopback service).
- Base + fixed module: scenario module 10 run / 10
  passed. Full suite 1231 run, FAILED (errors=1,
  skipped=25) — the error set is identical to the
  baseline (only the same `test_ollama_proposal`
  loopback fixture error), and the delta from baseline
  is exactly the 10 scenario tests.
- TRANSFERS: all 10 scenario tests pass identically at
  `8775fcf` with the fixed module as the only delta.
  NO EFFECT: tests and documentation only;
  `authority_effect=none` at both states.
  NEGATIVE TRANSFER: none observed.

### Head results (2026-12-04, same disposable environment)

- Scenario module at the new head: 10 run / 10 passed.
- Full suite at the new head: 1231 run, FAILED
  (errors=1, skipped=25). The single error is the same
  pre-existing `test_ollama_proposal` loopback fixture
  error recorded at base above — unchanged at base and
  at head, and not fixed by this change.

Claim classification for this addendum: the kernel-
behavior, temporal-transfer, and suite-count claims
above are Verified — executable evidence in the
disposable environment described, at the exact commits
named. No authority is gained, narrowed, or changed by
this fix pass (`authority_effect=none`); changes are
test-only plus this appended record.
