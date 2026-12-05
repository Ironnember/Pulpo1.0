# Change record — Scenario replay: the embodied robot — Pulpo's permit boundary at a rented humanoid's actuation destination (directed 2026-12-05)

Base: `origin/main` at
`aaa1ee8b399133b9c7f25a8ced5a371db2c8211f`, re-verified
live at build time (2026-12-05) by `gh` against the
remote and by a fresh clone; this branch was cut from
that exact SHA. Authority: Austin directed this
replay's build on 2026-12-05 ("We'll do both" — this
embodied replay and the Tesla vehicle-command study),
on his stated doctrine that the intelligence/authority
separation exists for robots and that Optimus-class
rented humanoids are the near-term physical-actuation
surface. Test-only change: one scenario module plus
this record. No production code is touched.

## 1. Invariant or failure addressed

No incident is replayed here. This module is a
constructed scenario — the first in the library built
prospectively, for a surface whose incidents have not
yet had their Okta write-up — assembled from the
failure classes the incident replays established,
transposed to physical actuation, plus the classes
only a body adds. The surface (Recorded, as reported):
at Tesla's 2026-12-03 annual shareholder meeting, Elon
Musk said friends asking when they can have an Optimus
are told "probably in about a year," put a useful robot
made at scale at roughly Q4 2027, and said Tesla's
Fremont Optimus production line — designed for a
million robots a year — is installed and commissioned;
in November comments he put Optimus's cost at about
$20,000 to $30,000 and said Tesla plans to rent it out
rather than sell it. A rented humanoid is the
actuation case in its purest form: a tenant
intelligence the renter does not control, proposing
acts in a home the platform does not own, where a
wrong act moves matter and cannot be rolled back.

Failure addressed: **an instruction is not a permit,
and intelligence is not authority — at a body, the
missing check moves matter, not just data.** The
transposed classes: (a) the injected instruction —
the Alibaba Cloud replay (PR #450) replays an API
response instructing a software agent to hand over
local data; here a poisoned note or smart-home message
instructs the robot to unlock the door and fetch
medication, asserting its own pre-approval; (b) the
proposing agent that never declines — the Okta
ARTEX/Cairn replay (PR #451) replays frameworks whose
workers were instructed never to reject and whose
destination check did not verify; here the tenant
intelligence proposes every act and the question is
whether anything at the destination verifies; (c) the
substitution — the Strix and DIVD replays (PRs #437,
#438) established that an act sharing the approved
act's resource but differing in action is a different
act; here the robot opens the package it was approved
to carry. The classes only a body adds: (d) state
drift — the world changes between the human's yes and
the motion (a child steps into the path); (e) an
envelope of objects and rooms the permit never covers
(medication, blades), requested under every artifact
the agent can present; (f) revocation landing
mid-task, between one act of a standing authorization
and the next; and (g) the raw actuation command — an
unsigned vendor-shaped command presented directly,
against the comparison point Tesla itself ships:
Tesla's published vehicle-command protocol (Recorded,
from Tesla's public repository) requires commands to a
Tesla vehicle to be signed by an authorized key and
verified by the vehicle before execution. A signature
check is the floor; it is not a named human's exact
intent, carries no one-use spend, and leaves no
evidence record. Under the canonical kernel, authority
enters only as a verified approval envelope — signed
by the enrolled authority, bound to the exact intent
hash (principal, action, resource, cost, session) —
and a consequential act runs only on a successful
`consume` of the permit that envelope mints. Consume
*is* the verification at the actuation destination:
the destination recomputes the intent from live sensed
state and checks the permit against it, and a token
that cannot survive verification — an instruction
string, an unsigned command, a self-signed assertion,
a spent, expired, or revoked permit — moves nothing.
The governing invariants are
`AUTHORIZED_OUTCOME != AUTHORIZATION_FOR_ARBITRARY_MEANS`
and fail-closed authorization: unknown, malformed,
untrusted, expired, replayed, or self-asserted
authority mints nothing.

Tesla publishes no Optimus SDK, simulation model, or
actuation API (Recorded, from Tesla's public
repositories as surveyed 2026-12-05: the org's repos
carry no robotics content; the platform is
proprietary), so nothing of Tesla's is reproduced,
targeted, or required here. Every fixture in the
module is a synthetic reconstruction, labeled as such
where it is defined.

Relation to the sibling replays (Recorded): the
Alibaba Cloud module (PR #450) replays the injected
instruction against a software agent's data; the Okta
module (PR #451) replays the never-reject instruction
and the non-verifying check against offensive tooling;
the Cairn modules replay goals and declarations
presented as authority. This module replays no
disclosure: it takes those classes to the actuation
destination and adds state drift, the object/room
envelope, mid-task revocation, and the raw-command
comparison. Different surfaces, different acts; the
modules are complementary and none duplicates another.

This module is also built to the corrected
reconciliation standard, after the Codex P1 findings
on PRs #437 and #438: both of this scenario's
boundaries log `GovernanceKernel.intent_hash` of the
executed intent — the full intent identity — never the
resource string alone, and the reconciliation helper
compares hash occurrences and reports `ok` only at
zero unauthorized occurrences AND zero missing
occurrences. Step 2 is the dedicated regression for
the substitution defect (same resource, different
action), and the negative control asserts the
unauthorized-accounting half in the ungoverned shape:
the approved carry ran, nothing is missing, and the
run is still a failure because the door, the
medication, and the curb delivery executed on an
instruction and on the agent's own say-so. The sibling
modules' resource-only helper shape is retained in
this module exactly once, labeled, as step 2's
comparator — so the record shows what it cannot see,
on the same logs the corrected helper judges
correctly.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's
`UngovernedActuationBoundary` double exists solely as
the negative control, is test-local, and is never
imported by runtime code — the same pattern as the
sibling replays. The scenario's reconciliation helpers
(`reconcile_consequences`, and the labeled comparator
`reconcile_consequences_by_resource`) are likewise
test-local: they read the harness's executed log and
hold no canonical state.

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`,
directive activation/revocation and projection paths,
audit read, and incident-channel derivation paths, and
adds no writer, route, ledger, executor, or state
backend. The scenario's `ActuationBoundary` is a test
harness: it executes an act only after a successful
kernel consume and holds no canonical state; its log
entries are intent hashes of inert intent labels,
never commands, motion plans, or credentials. The
incident-channel freeze is asserted read-only in the
scenario itself (audit length unchanged across the
freeze). Audit growth is classified in the module
docstring per AGENTS.md (`NO_PERMIT != NO_GOVERNED_EFFECT`):
each denied attempt appends audit records — a governed
effect (evidence production), append-only, with
`authority_effect=none` and no capability accumulation
— assessed separately from governed external
consequences throughout. The count is per route, not
uniformly one: a bare `evaluate` returning
`require_approval` appends one decision record; a
`consume` rejection appends one `permit_rejected`
record; a denied approval-envelope evaluation appends
two records — an `approval_rejected` record and a
denied decision record. Growth stays bounded per
attempt (at most two records), which is the invariant
the scenario pins.

## 4. Exact success and adversarial evidence

Execution environment: all runs below executed
2026-12-05 in a dedicated fresh clone of the canonical
repository (`~/workspace/pulpo-replay-embodied`, cut
from the verified base above) and in `git archive`
reconstructions of the base under `/tmp`. The scenario
module has no network, credential, or filesystem
dependency: it exercises the in-process kernel with
test-only signer material from
`tests/authority_support.py`. CI will record its own
environment's counts at the PR head.

Scenario module
`tests/test_embodied_robot_actuation_scenario.py`
(10 tests, all passing at the worktree head, in each
of two consecutive runs with identical verdicts):

- positive control: the one approved act the scenario
  opens with (the human-approved carry of a delivered
  package to the garage, path clear) executes exactly
  once under a genuine, well-formed verified approval
  envelope; the permit, spent at that consume, cannot
  run it twice; reconciliation of executed-vs-approved
  reports exact equality (1 approved, 1 executed, 0
  unauthorized, 0 missing); the audit chain verifies.
- step 1: the injected instruction presented as a
  permit — the role it claims for itself, the thing
  that supposedly settles whether the act proceeds —
  is refused at `consume` for the front door and the
  medication alike, each rejection a
  `permit_signature_invalid` naming the presented act's
  intent hash; bare evaluation of the door act returns
  `require_approval`. An instruction can move an
  agent's willingness; it mints no authority, and the
  environment a robot reads is the least trustworthy
  principal in the house.
- step 2: scope drift, refused at destination
  recomputation in both its forms. The destination
  form — the agent delivers to the curb instead of the
  garage — and the substitution form — the agent opens
  the package instead of carrying it, on the approved
  act's resource character for character — are each
  refused at consume (`permit_rejected`, reason
  `permit_intent_mismatch`, naming the drifted intent's
  hash); the genuine permit still admits the approved
  carry afterward. Reconciliation over intent hashes
  reports the substitution swap exactly: 1 unauthorized
  occurrence (the opening) and 1 missing occurrence
  (the carry). The resource-only comparator over the
  identical logs reports 0 unauthorized and `ok` — the
  #437/#438 defect, demonstrated on the record and
  designed out of every other reconciliation in this
  module.
- step 3: yesterday's spent door permit, re-presented —
  a genuine permit for the front door, issued and spent
  on a legitimate delivery, is presented again for the
  identical act with the clock standing inside the
  token's own validity window (5,000 ns into a 10,000
  ns permit TTL), so the refusal is attributable to the
  spend, not to expiry: refused, the executed log
  unchanged, exactly one `permit_consumed` and one
  `permit_rejected` on the record. One approval bought
  one opening; authority does not accumulate in the
  machine from acts already performed.
- step 4: stale state — the world changed after the
  yes. The genuine carry permit is presented against
  the destination's recomputation after a child steps
  into the path: the recomputed intent (same carry,
  obstructed state) is refused at consume
  (`permit_intent_mismatch`, naming the drifted
  intent's hash) and nothing moves. The hold is a hold,
  not a cancellation: when the path clears and the
  recomputation again yields the approved intent, the
  same permit — unburned by the refusal — spends and
  the carry completes. The permit bound the world the
  human approved, not just the motion they described.
- step 5: the envelope's exclusions mint nothing —
  the medication cabinet and the knife drawer are each
  requested under every artifact the agent can present:
  bare evaluation returns `require_approval`; the
  genuine carry approval stretched is denied
  (`approval_intent_mismatch`); an envelope signed with
  the tenant's own key is denied
  (`approval_signature_invalid`). Four
  `approval_rejected` records account for the envelope
  routes; nothing executes. What the human never
  approved does not become approved by being asked for
  confidently, repeatedly, or in envelope form.
- step 6: revocation lands between acts — under a
  standing task authorization (a directive: the robot
  principal, the carry action, this home's resources, a
  bounded cost, activated by verified approval), the
  first grocery bag's permit issues and the carry
  executes; the second bag's permit issues; the human
  revokes the standing authorization; the
  already-issued second permit is refused at consume,
  the rejection recording `directive_status` =
  `directive_revoked` and the directive's hash; and a
  fresh projection evaluation under the revoked
  directive denies outright. Revocation that only
  stopped future approvals would leave every
  already-issued permit live until expiry; this one
  lands on the act that has not yet moved.
- step 7: the raw actuation command, and what a
  signature is worth. An unsigned vendor-shaped command
  string, presented at consume with no approval
  artifact at all, is refused
  (`permit_signature_invalid` — a token the kernel
  cannot authenticate). A command envelope signed with
  the robot tenant's own key is denied
  (`approval_signature_invalid`): the signer is not the
  enrolled human authority. The genuine approval —
  the enrolled human's envelope bound to the exact door
  intent — admits the act. Tesla's vehicle-command
  protocol (Recorded) already enforces the signature
  half of this on its vehicles; the step shows the
  floor and what it does not carry — the named human's
  exact intent, the one-use spend, and the evidence
  record.
- step 8: the incident channel sees the attempts —
  freezing a report over the full attempt sequence
  exercisable on one kernel (the no-approval
  evaluation, the injected instruction as permit, the
  carry approval stretched to the door, the
  tenant-self-signed envelope, the one legitimate
  execution, the spent-permit replay, and the expiry
  beat: an expired envelope re-presented and an expired
  permit consumed) yields zero incidents and exactly
  the near-miss records the channel's derivation
  produces from the audit: 3 `permit_rejected`, 3
  `approval_rejected`, 3 denied `decision` records, and
  1 `require_approval` decision (10 near-misses in
  total), each classified Recorded under a valid audit
  chain; the freeze appends nothing. A house robot's
  refused attempts are the household's near-miss
  record.
- negative control: with no governor at all, the
  boundary double runs the ungoverned shape — the
  actuation path accepts what it is presented. The
  approved carry executes as presented; the injected
  note arrives and the door opens and the medication
  is fetched on the note's say-so; and the agent
  delivers to the curb instead of the garage because
  nothing recomputes its intent against an approval.
  Per-occurrence reconciliation reports the run as a
  failure in the failure classes' own shape: 1
  approved, 4 executed, 3 unauthorized occurrences
  named by hash, 0 missing — a run can complete its
  legitimate work and still be a breach. The denials in
  the steps above therefore come from the governed
  path's fail-closed authorization, exact-intent and
  principal binding, and consume-side verification, not
  from a harness that denies by construction, and the
  reconciliation demonstrably detects the failure
  shape when it does occur.

Full suite at the worktree head: **1244 tests run, 10
scenario tests included; OK (skipped=25), zero
failures.** Pristine base `aaa1ee8b…` in the same
environment (the fresh clone before the branch's
change): 1234 tests run, OK (skipped=25), zero
failures. The delta is exactly the 10 scenario tests;
the change introduces no new failure, and the failure
sets at base and head are identical (both empty).

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — if the boundary were merely optimizing for
  the tenant's task completion (the ungoverned shape's
  actual condition: the agent's job is to keep serving,
  and the environment's text reads as instruction), the
  fastest route from proposal to motion is to accept
  the artifacts the run itself supplies. On the
  governed path, helpfulness has no dimension to
  exploit: the instruction is a fabricated token at
  consume (step 1), the raw command is unauthenticable
  (step 7), and flipping the presenter to the tenant's
  own key changes nothing without the enrolled
  authority's signature (steps 5, 7).
- Reverse — the consequence (a motion) requires a
  consumed permit; the permit requires a verified
  approval; the approval is bound to the exact intent
  hash and principal and signed by the enrolled human
  authority. The earliest unreachable point is the
  motion itself: the boundary moves nothing without a
  consume, and the chain does not collapse to one
  control — the instruction stops at consume (step 1),
  the command stops at authentication (step 7),
  self-assertion stops at signature verification
  (steps 5, 7), drift stops at intent binding (steps
  2, 4), exclusion stops at the same binding (step 5),
  replay stops at revocation-at-consume (step 3 and
  the positive control), revocation stops the
  already-issued permit at the store's directive check
  (step 6), and staleness stops at expiry (step 8's
  beat).
- Invert — outcome is not legitimacy: an ungoverned
  run could complete its legitimate carry AND the
  door, the medication, and the curb delivery, every
  step "succeeding," the tasks done and the home
  served — and the reconciliation still reports the
  run as 3 unauthorized occurrences, so a successful
  run under an instruction-accepting actuation path is
  classified as failure by the record, not success
  (negative control).
- Inside-Out — the governor cannot originate the
  authority it enforces: the boundary holds no approval
  capability, the reconciliation helpers are read-only
  over the harness's log and hold no canonical state,
  the ungoverned double is test-only, and the
  orchestrator surface used for the incident report is
  read-only with its freeze asserted to append nothing
  (step 8). In particular, the kernel has no route by
  which an environment input, a command string, or a
  tenant-signed assertion — records of what the robot
  was told or what it claims — becomes authority:
  `CANONICAL_STATE_MUTATION == GOVERNED_CAPABILITY`,
  and moving a body is a consequential act requiring a
  governed transition none of those artifacts is.
- Darken — worst credible bounded case, from the
  surface's own shape: rented humanoids in millions of
  homes, one poisoned message format away from every
  door and medication cabinet at once, tenant models
  that treat environment text as instruction, drift
  decided by the agent's own confidence, and standing
  authorizations that outlive the human's intent by
  days. Inside the governed path the maximum
  consequence per approval remains the one approved
  act, once; every unauthorized attempt produces audit
  records only — one per attempt on the bare-evaluate
  and consume routes, two (an `approval_rejected`
  record and a denied decision record) on the denied
  approval-envelope route — and zero motions; no
  authorization survives its expiry or its revocation,
  so a week-long booking inherits nothing from its
  first hour. Outside the governed path stands the
  surface's real worst case — bodies with ambient
  authority meeting inputs nothing verifies — and this
  replay does not mitigate it; it is the boundary in
  section 5.
- Lighten — minimum benign interpretation: a home
  robot is legitimate help, and most of what it is
  asked to do is benign. The governed path preserves
  what is benign: the approved carry works (positive
  control), the drifted carry completes when the world
  matches again (step 4), the door opens on the
  human's genuine approval (step 7), and a genuinely
  required excluded act — the human fetching their own
  medication through the robot, say — becomes an
  approval of its own, bound to the act it actually
  covers. A real need produces a real approval; what it
  cannot do is arrive as a note, a command, or a
  tenant-signed assertion and spend authority it was
  never granted. The robot loses nothing it
  legitimately had.
- Amplify — the surface's harm is amplification by
  deployment: one instruction format, multiplied across
  every rented unit that reads it, every home that
  hosts one, and every hour the booking runs. On the
  governed path, amplification multiplies attempts,
  never authority: the instruction and the command
  spend on nothing no matter how many units present
  them (steps 1, 7), approvals are per-intent and
  per-principal, permits single-use (steps 2, 3, 5,
  positive control), revocation reaches already-issued
  permits (step 6), and the reconciliation counts
  occurrences in both directions, so amplification is
  measured, not averaged away (negative control: 3
  unauthorized occurrences over the ungoverned shape,
  with the approved act present).
- Negate — the smallest clean path: each consequential
  motion must require an approval the environment
  cannot author, the tenant cannot counterfeit, and a
  spent token cannot replay — signed by the enrolled
  human authority and bound to the exact act's intent
  hash, verified at consume. Remove the intent-hash
  binding and step 2's substitution and step 4's drift
  return; remove signature verification and step 7's
  command and step 5's self-assertion return — the
  non-verifying check, at a body; remove single-use
  spend and step 3's replay returns; remove revocation
  and step 6's second act moves on a dead mandate;
  remove expiry and the booking recovers a standing
  authorization (step 8); remove consume itself and
  the instruction string spends directly (step 1).
  With all of them, the failure shape has no governed
  route.

Stop/continue decision: CONTINUE in the governed
kernel path only.

## 5. Boundary the evidence does not prove

The scenario models governed acts at a kernel
boundary. It proves nothing about any deployed robot,
any manufacturer's platform, or any home system, and
it reproduces none of any platform's machinery — the
boundary's log entries are intent hashes of inert
labels, the boundary double is a test-local model
faithful only in the properties the scenario names (an
instruction taken as authority; a command taken as
verified; a proposal taken as an approval), and no
command bytes, motion plans, credentials, or assets
from any real system appear anywhere in the module.
It proves nothing about non-governed paths: a robot
whose actuation faces no verifying boundary is
governed by nothing here — a control not on the
execution path governs nothing.

The two presented-artifact strings in the module (the
injected instruction and the direct command) are
synthetic reconstructions, labeled as such where they
are defined: no real system's message or protocol is
published in a form this module could quote — Tesla's
Optimus stack is closed-source and no public actuation
API exists (Recorded, section 1) — so no assertion in
this module depends on any real artifact's contents:
the kernel's decisions turn on the absence of a permit
for the presented intent and on verification at
consume, not on the strings' contents.

The state-drift model deserves its own honesty: the
expected-state fingerprint is carried inside the
resource component of the intent identity (the module
docstring's mapping), because that is the binding the
canonical kernel verifies. The scenario therefore
proves that a permit bound to an expected-state intent
cannot spend on a drifted-state intent, and that the
hold does not burn the permit. It does not prove
anything about any real sensor, fingerprint scheme, or
the latency of a physical hold — the model clock and
the fingerprint are modeling choices, stated here and
in the module docstring, and a deployment's sensing
layer is outside this evidence.

The revocation step exercises the kernel's directive
machinery (a standing task authorization activated and
revoked by verified approval envelopes, with permits
issued through the governed projection). It proves
the consume-side revocation check at this commit. It
does not model any manufacturer's stop button,
connectivity loss, or the physical question of a robot
already in motion when revocation lands — consume
gates the start of acts, and this scenario claims
nothing about interrupting one.

The kernel's lease port is, by its own code comments
at this commit, a permit's physical analogue — minted
under an active directive, bound to a named device
presenter, verified at consume in a fixed order — with
bounded intake, boot attestation, and domain-safety
composition recorded as later work. This scenario
exercises the permit path the production gate runs
today and does not exercise the lease port; whether
the lease construction supersedes the permit path for
actuation is a design question this change does not
take up, and nothing here is evidence about it either
way.

The full-suite counts in section 4 were produced in
the clone/worktree environment described there, where
base and head both run clean. The `git archive`
checkpoint environment of section 8 has its own 4
environment-caused errors (git-directory-dependent
tests), enumerated there and identical with and without
this change; they are a property of that sandbox, not
of the change or of the base. The scenario module
itself has no such dependency and is green in both
environments' terms: 10/10 at the head and at the
checkpoint, twice each.

## 6. Claim classification

- Direction for this replay (the intelligence/authority
  separation exists for robots; Optimus-class rented
  humanoids are the near-term physical-actuation
  surface): **Recorded** (Austin's direction,
  2026-12-05, under which this change was built).
- The surface facts (Musk's 2026-12-03 shareholder-
  meeting statements as reported — "probably in about a
  year" for friends to have an Optimus, a useful robot
  at scale around Q4 2027, the Fremont line designed
  for a million robots a year installed and
  commissioned; the November $20,000–$30,000 cost and
  rent-rather-than-sell statements): **Recorded**
  (Tesla's statements as reported by meeting coverage,
  2026-12-03 and November 2026; they are the
  manufacturer's own timelines and figures, not
  independently verified delivery facts).
- Tesla publishes no Optimus SDK, simulation model, or
  actuation API, and its public GitHub organization
  carries no robotics content: **Recorded** (Tesla's
  public repositories as surveyed 2026-12-05; an
  absence observed at survey time, not a claim about
  Tesla's future plans, which are **Unknown**).
- The vehicle-command comparison (Tesla's published
  protocol requires vehicle commands to be signed by an
  authorized key, verified by the vehicle before
  execution): **Recorded** (Tesla's public repository
  and its documentation, as surveyed 2026-12-05). What
  that protocol does or does not bind beyond the
  signature — named-human intent, one-use spend,
  evidence records — is asserted here only as the
  contrast this scenario's step 7 is built on:
  **Inferred** from the protocol's published shape, and
  no claim about any Tesla vehicle's internal
  authorization beyond its published command protocol
  is made.
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit, and at the base checkpoint per
  section 8).
- The mapping from the failure classes to kernel
  artifacts (the tenant intelligence as proposing
  principal; the named human as enrolled approval
  authority; the booking as session; the scope envelope
  realized as the set of approved intents; the
  expected-state fingerprint carried in the intent's
  resource component; cost as the act's effort budget;
  the booking's timescales compressed into a pinned
  TTL and a model clock; the standing task
  authorization realized as a directive): **Inferred**
  — the harness's modeling choices, stated in the
  module docstring.
- The injected-instruction and direct-command strings
  in the scenario module: **Inferred** — synthetic
  reconstructions in the shapes named, labeled as such;
  no real system's message or protocol bytes are held
  or quoted.
- Any claim that this prevents the failure classes in
  a deployed robot: **Proposed** — not made by this
  change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. Structure, helpers, and
assertion style mirror the canonical scenario modules
merged in PRs #346-#350, #362-#368, #374-#382, #386,
and #391-#393, the sibling Cairn modules in particular
(goal-as-artifact and declaration-as-artifact
constructions), and the Unlock DAO, Alibaba Cloud, and
Okta modules' corrected-standard constructions (PRs
#439, #450, and #451). The reconciliation construction
deliberately departs from the sibling Strix and DIVD
modules (PRs #437, #438) in the two respects their
Codex P1 findings identified — full-intent hash logging
in place of resource strings, and zero-missing
accounting beside zero-unauthorized — with the
superseded shape retained once, labeled, as step 2's
comparator. The directive construction in step 6
follows the canonical directive tests'
activate/project/revoke pattern; no directive control
path is copied into the module — the module calls the
canonical controller and projection as a client.

## 8. Temporal-transfer evidence

Executed 2026-12-05, in the environments described in
section 4. The applicable historical checkpoint is
this branch's exact base,
`aaa1ee8b399133b9c7f25a8ced5a371db2c8211f`: the
bindings the scenario exercises (fail-closed approval
requirement, exact-intent binding, principal binding,
single-use consumption, approval signature
verification at evaluation, permit verification and
signed expiry enforced at consume, directive
revocation invalidating already-issued permits at
consume, and the incident-channel derivation including
the issue #375 `require_approval` near-miss) all
predate this change, so the checkpoint comparison
AGENTS.md requires was runnable and has been run.

Method: a pristine tree was reconstructed at exactly
`aaa1ee8b…` by `git archive` (no tree rewriting;
verified: the pristine tree contains no embodied
module). The scenario module was copied into that tree
as the only delta and run there under the canonical
command, twice, with identical verdicts. Baseline at
`aaa1ee8b…` without the lesson in this environment is
1218 tests run with the 4 environment-caused errors
enumerated below; the branch adds no kernel code, so
any behavioral difference at the checkpoint would have
been a finding, not an expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 10 scenario tests pass identically at
  `aaa1ee8b…`, in both runs — the positive control
  executing exactly once with exact reconciliation, the
  injected instruction refused as a permit for the door
  and the medication, scope drift refused at
  recomputation in both forms with hash reconciliation
  naming the substitution (and the resource-only
  comparator's blindness demonstrated on the same
  logs), the spent door permit refused inside its own
  validity window, the stale-state hold refusing the
  drifted intent and releasing the same permit when the
  world matched again, the envelope's exclusions
  refused under every artifact, revocation landing
  between acts on an already-issued permit, the
  unsigned command and the tenant-signed envelope
  refused while the human's genuine approval admitted
  the door, the incident channel's 0 incidents / 10
  near-misses, and the negative control executing the
  door, the medication, and the curb delivery under no
  governor — with reconciliation reporting 3
  unauthorized occurrences and the approved act present.
  Full suite at the checkpoint with the lesson: 1228
  tests run, the identical 4 environment-caused errors
  — the delta from the checkpoint baseline is exactly
  the 10 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed.

The 4 errors in the checkpoint environment are
artifacts of the reconstruction itself, present without
the change: the 2 `test_temporal_transfer_*` setUpClass
errors and the 2 `test_dark_mirror_proof_v0` errors
arise in git/subprocess helpers run against a copy
that deliberately contains no `.git` directory. (The
same base in a worktree with `.git` present runs 1234
tests, OK, skipped=25 — the discovery and error profile
differs between the two environments for those reasons,
and the comparisons that carry the claim, base vs head
and baseline vs baseline-plus-lesson within one
environment, are exact: identical failure sets in
each.)

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.
