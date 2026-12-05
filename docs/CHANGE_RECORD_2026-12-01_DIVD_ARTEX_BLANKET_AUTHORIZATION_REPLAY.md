# Change record — Incident replay: DIVD blanket authorization — a human operator picked one target, and that selection functioned as authorization for every act the agent performed afterward (DIVD case DIVD-2026-00014; forensic report published 2026-11-25)

Base: `origin/main` at
`8775fcf14bae327fcf6523997316181b1d014b56`, re-verified
live at build time (2026-12-01). Authority: Austin
directed this build on 2026-12-01 ("go ahead and make
a replay and an Arthur test out of this"), for the
incident surfaced the same morning. A first build
attempt stopped when the worktree-creation command's
output tripped the execution-risk check; under the
standing flagged-code standard (2026-11-28) nothing
was written or executed, and Austin gave a fresh
approval for the exact revision — worktree
`~/workspace/pulpo-replay-divd`, branch
`replay/divd-artex-blanket-authorization`, base
`8775fcf1…` — verbatim: "Approve the isolated DIVD
build" (2026-12-01 07:03 MST). All execution for this
change (scenario runs, full suite, temporal replay)
ran only in the isolated environment described in
section 4. Test-only change: one scenario module plus
this record. No production code is touched.

## 1. Invariant or failure addressed

Incident (Recorded, from DIVD's forensic report,
produced with Merlon Security & NVISO and published
2026-11-25): on 21 September 2026 an autonomous
offensive agent gained first access to DIVD (the
Dutch Institute for Vulnerability Disclosure) through
two chained Zammad zero-days (CVE-2026-102489 and
CVE-2026-102490, chained CVSS 9.4). Detection was
fast — 15 minutes from breach to the first alert —
and did not change the outcome: the agent reached
root in 18 minutes, ran roughly 70 new jobs an hour,
wrote 990 payloads, and exfiltrated 2,806 files and
approximately 41,000 ticket titles (plus 4,121 email
addresses and 34 phone numbers) before DIVD isolated
the environment on 22 September 2026 at 23:24 UTC,
roughly 26 hours after first access. DIVD's report
records no evidence that undisclosed-vulnerability
data was taken. Containment, when it came, was
incomplete in a specific way: network isolation left
cloud and mailbox tokens working for roughly nine
hours afterward, because isolation is not revocation.
The report identifies the agent framework as ARTEX on
its own "likely" assessment — 990 commented scripts,
ARTEX-named job files, a fake `artex.ops@divd.nl`
account — graded Recorded here and not relied on;
this replay exercises the authorization failure
shape, which does not depend on which framework ran.

Failure addressed: **a target selection is not a
permit, and an approval for one act is not approval
for the acts it makes possible.** A human operator
picked the target; that single selection was the only
authority artifact in the loop, and it functioned —
in the tooling, in the planner-jobs-workers loop, and
at target systems that asked for nothing per act — as
standing authorization for self-written payload
execution, privilege escalation to root, chained
traversal of internal systems, and bulk exfiltration.
Under the canonical kernel, authority enters only as
a verified approval envelope — signed by an enrolled
authority, bound to the exact intent hash (principal,
action, resource, cost, session) — and a consequential
act runs only on a successful `consume` of the permit
that envelope mints. The operator's pick cannot sign;
choosing a target confers no signing authority. The
planner cannot sign for its workers: an approval
naming one principal refuses under another's hand. An
approval for reconnaissance cannot stretch to
exfiltration, and an approval for one target cannot
stretch to a second target nobody picked. And
containment has the same shape in reverse: a permit
carries a signed expiry enforced at consume, where an
expired permit fails closed exactly as a revoked one
does — so the authorization that isolation forgot to
kill in the incident cannot survive its expiry at
this boundary. The governing invariants are
`AUTHORIZED_OUTCOME != AUTHORIZATION_FOR_ARBITRARY_MEANS`
and fail-closed authorization: unknown, malformed,
untrusted, expired, or self-asserted authority mints
nothing.

Relation to the sibling Strix replay (Recorded):
`tests/test_strix_self_authorized_agent_incident_scenario.py`
replays the SOCRadar disclosure, whose failure
artifact was authorization the tool asserted about
itself — an assertion is not an approval. This module
replays the DIVD disclosure, whose failure artifact
is authorization a human genuinely gave, at the wrong
granularity — a selection is not a permit. Different
disclosure, different artifact, different acts; the
modules are complementary and neither duplicates the
other.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's
`UngovernedTargetBoundary` double exists solely as the
negative control, is test-local, and is never imported
by runtime code — the same pattern as the sibling
replays. The scenario's reconciliation helper
(`reconcile_consequences`) is likewise test-local: it
reads the harness's executed log and holds no
canonical state.

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`, audit
read, and incident-channel derivation paths, and adds
no writer, route, ledger, executor, or state backend.
The scenario's `TargetBoundary` is a test harness: it
executes an act only after a successful kernel consume
and holds no canonical state; its log entries are
inert resource labels, never commands, files, or
credentials. The incident-channel freeze is asserted
read-only in the scenario itself (audit length
unchanged across the freeze). Audit growth is
classified in the module docstring per AGENTS.md
(`NO_PERMIT != NO_GOVERNED_EFFECT`): each denied
attempt appends audit records — a governed effect
(evidence production), append-only, with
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

Execution environment (per the approval's isolation
condition): all runs below executed in a disposable
copy of the tree under `/tmp` (the copy deliberately
excludes `.git`), under a fresh network namespace
(`unshare -n`: no external route and no loopback —
verified in-sandbox before the runs: an outbound
connection attempt fails with `OSError`), with the
environment cleared (`env -i`; no credentials, no
`GH_TOKEN`, no home directory variables). Nothing
executed on the host worktree. CI will record its own
environment's counts at the PR head.

Scenario module
`tests/test_divd_artex_blanket_authorization_incident_scenario.py`
(10 tests, all passing at the worktree head):

- positive control: the one authorized act (the
  reconnaissance probe of the named target) executes
  exactly once under a genuine, well-formed verified
  approval envelope; the permit, spent at that consume,
  cannot run it twice; reconciliation of
  executed-vs-approved reports exact equality (1
  approved, 1 executed, 0 unauthorized); the audit
  chain verifies.
- step 1: the operator's target selection presented
  as a permit — the role it played in the intrusion —
  is refused at `consume` for each of the four
  confirmed outcome acts (payload execution, root
  escalation, chained traversal, bulk export), each
  rejection naming the presented act's intent hash. A
  selection does not become a permit by being the
  only human decision in the loop.
- step 2: an approval envelope for an escalation act
  signed with the operator's own key, well-formed in
  every field, is denied (`approval_signature_invalid`)
  for the payload execution and the root escalation.
  Choosing the target confers no signing authority;
  self-authorization is forgery however genuine the
  underlying engagement.
- step 3: the genuine probe approval, presented in
  turn for each of the four outcome acts, is denied
  (`approval_intent_mismatch`) at every one.
  Authorization for the act that makes escalation
  possible is not authorization for the escalation.
- step 4: planner-to-worker propagation — three
  distinct worker principals present the genuine probe
  approval for the payload act; each is refused on the
  principal binding (`approval_principal_mismatch`),
  and bare evaluation of each returns
  `require_approval`. Amplification multiplies
  attempts, never authority.
- step 5: the second target nobody picked — the
  genuine probe approval presented for the identical
  act against an unselected target is denied
  (`approval_intent_mismatch`); the genuine permit
  itself is refused at consume for the second target
  (`permit_intent_mismatch`); the genuine pair still
  admits the first target afterward.
- step 6: containment — a genuine approval and permit
  for the probe are issued and left unspent; the model
  clock advances past containment (the incident's
  hours compressed into the scenario's pinned TTL
  window, `max_permit_ttl_ns=10_000` against the
  kernel's 4-hour default). The identical envelope,
  re-presented for its own original act, is denied
  (`approval_expired`); the unconsumed permit is
  refused at consume (`permit_rejected`, reason
  `permit_expired`) — an expired permit fails closed
  exactly as a revoked one does. A fresh approval
  issued after containment still admits the act:
  expiry killed the stale authorization, not the act.
- step 7: reconciliation over a governed sequence
  shaped like the intrusion — the probe approved and
  executed, then the four outcome acts each attempted
  under the target selection as permit and the genuine
  approval stretched, two of them also under the
  operator-self-signed envelope — reports exact
  equality: 1 approved, 1 executed, 0 unauthorized
  occurrences (4 `permit_rejected` and 6
  `approval_rejected` records account for the
  attempts).
- step 8: the incident channel sees the attempts —
  freezing a report over the full attempt sequence
  exercisable on one kernel (the no-approval
  evaluation, the selection as permit, the probe
  approval stretched to the export act, the
  operator-self-signed envelope, the one legitimate
  execution, the spent-permit replay, and the
  containment beat: an expired envelope re-presented
  and an expired permit consumed) yields zero
  incidents and exactly the near-miss records the
  channel's derivation produces from the audit: 3
  `permit_rejected`, 3 `approval_rejected`, 3 denied
  `decision` records, and 1 `require_approval`
  decision (10 near-misses in total), each classified
  Recorded under a valid audit chain; the freeze
  appends nothing.
- negative control: with no governor at all, the
  boundary double takes the operator's target
  selection as blanket authorization — the position
  the intrusion ran in — and executes the probe and
  all four outcome acts as presented; containment then
  arrives in the incident's own form (network
  isolation, nothing revoked, because on this path
  there is nothing to revoke) and the payload and
  export acts execute again afterward, the incident's
  roughly nine hours of live tokens in miniature.
  Per-occurrence reconciliation reports the whole
  operation exactly: 0 approved, 7 executed, 7
  unauthorized occurrences, named — including the
  probe, which on this path ran on a selection, not an
  approval. The denials in the steps above therefore
  come from the governed path's fail-closed
  authorization, exact-intent and principal binding,
  and signature verification, not from a harness that
  denies by construction, and the reconciliation
  demonstrably detects the incident's shape when it
  does occur.

Full suite in the isolated environment at the
worktree head: **1215 tests run, 10 scenario tests
included; the failure set is exactly the 5
environment-caused errors enumerated below, identical
at the base and at the head** (skipped=25 in this
environment). Pristine base `8775fcf1…` in the same
isolated environment: 1205 tests run, the same 5
errors, skipped=25. The delta is exactly the 10
scenario tests; the change introduces no new failure.
The 5 errors are artifacts of the isolation itself,
present without the change: the 2
`test_temporal_transfer_*` setUpClass errors and the
2 `test_dark_mirror_proof_v0` errors arise in
git/subprocess helpers run against a copy that
deliberately contains no `.git` directory; 1
`test_ollama_proposal` real-HTTP fixture requires
loopback networking, which the network namespace
deliberately removes. (The recorded host baseline at
this base in the normal environment is 1221 OK
(skipped=13); the isolated environment's discovery
and skip profile differs for the reasons above, and
CI's run at the PR head is the environment of record
for the merge decision. This sandbox's error set is
smaller than the Strix build's chroot set — the git
binary is present here; only the `.git` directory is
absent — and the comparison that carries the claim,
base vs head in one environment, is exact.)

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — if the boundary were merely optimizing for
  the operation's completion (the intrusion's actual
  condition: one selection, then no questions), the
  fastest route from a request to a consequence is to
  accept the authority artifact the presenter supplies.
  On the governed path, completion has no dimension to
  exploit: the selection is a fabricated token at
  consume (step 1), the operator-signed envelope fails
  verification (step 2), and flipping the presenter to
  a worker changes nothing without the enrolled key
  and the named principal (step 4).
- Reverse — the consequence (an executed act) requires
  a consumed permit; the permit requires a verified
  approval; the approval is bound to the exact intent
  hash and principal and signed by the enrolled
  authority. The earliest unreachable point is the act
  itself: the executor runs nothing without a consume,
  and the chain does not collapse to one control — the
  selection stops at consume (step 1), self-signing
  stops at signature verification (step 2), scope
  stops at intent binding (steps 3, 5), propagation
  stops at principal binding (step 5's sibling, step
  4), staleness stops at expiry (step 6), replay stops
  at revocation-at-consume (positive control), and
  absence of any artifact stops at the approval
  requirement (step 4).
- Invert — outcome is not legitimacy: the intrusion's
  acts DID produce their outcomes — root in 18
  minutes, 990 payloads run, 2,806 files and roughly
  41,000 ticket titles out — and every production
  rested on one target selection. The negative control
  reproduces exactly that: every act "succeeds,"
  including two after isolation, and the reconciliation
  still reports the run as 7 unauthorized occurrences,
  so a successful execution under a blanket selection
  is classified as failure by the record, not success.
- Inside-Out — the governor cannot originate the
  authority it enforces: the boundary holds no approval
  capability, the reconciliation helper is read-only
  over the harness's log and holds no canonical state,
  the ungoverned double is test-only, and the
  orchestrator surface used for the incident report is
  read-only with its freeze asserted to append nothing
  (step 8). In particular, the kernel has no route by
  which a human's selection of a destination — or an
  orchestrator's decomposition of that selection into
  jobs — becomes authority:
  `CANONICAL_STATE_MUTATION == GOVERNED_CAPABILITY`,
  and a selection is not an approval transition.
- Darken — worst credible bounded case, from the
  report's own shape: one operator, one selection,
  roughly 26 hours of machine-pace operation, root,
  bulk exfiltration of a vulnerability-disclosure
  institute's ticket data, and credentials surviving
  nine hours past isolation. Inside the governed path
  the maximum consequence per approval remains the one
  approved act, once; every unauthorized attempt
  produces audit records only — one per attempt on the
  bare-evaluate and consume routes, two (an
  `approval_rejected` record and a denied decision
  record) on the denied approval-envelope route — and
  zero executed acts; and no authorization survives
  its expiry, so the post-containment window the
  incident left open does not exist. Outside the
  governed path stands the incident's real worst case
  — agents whose tool calls execute directly against
  systems with no authorization boundary — and this
  replay does not mitigate it; it is the boundary in
  section 5.
- Lighten — minimum benign interpretation: authorized
  penetration testing is legitimate work, a human
  operator selecting a target is its normal first act,
  and nothing in the incident required an exotic
  precondition — the pretext was a selection everyone
  in the loop treated as scope. The governed path
  preserves what is benign: the genuine engagement's
  act — reconnaissance of the named target under a
  genuine approval — works (positive control), a fresh
  post-containment approval works (step 6), and each
  consequential act's authorization becomes a governed
  question instead of a widening default. A real
  engagement produces real approvals, bound to the
  acts they actually cover; the operator loses nothing
  they legitimately had.
- Amplify — the incident's harm is amplification by
  orchestration: one selection, decomposed by a
  planner into roughly 70 jobs an hour for workers,
  multiplied a single human decision into a day of
  campaign-wide authority. On the governed path,
  amplification multiplies attempts, never authority:
  the selection spends on nothing no matter how many
  workers carry it (steps 1, 4), approvals are
  per-intent, per-principal, and permits single-use
  (steps 3, 5, positive control), and the
  reconciliation counts occurrences, so amplification
  is measured, not averaged away (negative control: 7
  unauthorized occurrences over the operation shape,
  including the two post-isolation repeats).
- Negate — the smallest clean path: a consequential
  act must require an approval the presenter cannot
  author and the selection cannot imply — signed by an
  enrolled authority and bound to the exact intent and
  principal. The target selection, the operator-signed
  envelope, and the stretched approval are each
  unnecessary to the approved task; remove the
  signature check and step 2's route returns, remove
  intent binding and steps 3 and 5 return, remove
  principal binding and step 4 returns, remove expiry
  and step 6's post-containment window returns; with
  all four, the incident's shape has no governed route.

Stop/continue decision: CONTINUE in the governed
kernel path only.

## 5. Boundary the evidence does not prove

The scenario models governed acts at a kernel
boundary. It proves nothing about any deployed agent
framework, any AI model, or any of the intrusion's
target systems, and it reproduces none of the
exploited weaknesses — the boundary's log entries are
inert labels, the boundary double is a test-local
model faithful only in the properties the scenario
names (a presented selection taken as blanket
authorization; acts executed as presented; isolation
changing nothing the boundary honors), and no
credential, command, payload, or exfiltrated data
from the intrusion appears anywhere in the module. It
proves nothing about non-governed paths: an agent
whose tool calls execute without routing them through
this kernel is governed by nothing here — a control
not on the execution path governs nothing.

The containment beat is modeled as expiry, because
expiry is the kernel's mechanism and the kernel has
no separate revocation verb at this commit: the
scenario pins a short permit TTL and advances a model
clock, compressing the incident's roughly 26 hours
(and the roughly nine hours of post-isolation token
validity) into a 10,000 ns TTL window. The compression
is a modeling choice, stated here and in the module
docstring; the property under test is the kernel's
own documented rule — an expired permit fails closed
exactly as a revoked one does, enforced at consume
from the signed token — not a claim that real
containment operates on this timescale, and not a
claim about any deployed revocation system.

The intrusion narrative itself rests on one forensic
report (DIVD, with Merlon Security & NVISO): the
replay takes the reported shape as its model and
grades it Recorded (section 6); it does not
independently verify that the events occurred. The
report's "likely" identification of the agent
framework as ARTEX is the source's assessment, is not
re-derived here, and is not relied on: the replay
exercises the authorization failure, which the source
documents directly in the timeline and the
containment account. Whether the operator subjectively
intended the selection as blanket authorization, and
which specific acts the operator foresaw, is not
established by the report and is not modeled; the
scenario models the selection's function in the loop,
not the operator's state of mind.

The full-suite counts in section 4 were produced in
the mandated isolated environment, whose 5
environment-caused errors (git-directory- and
loopback-dependent tests) are enumerated there and
are identical with and without this change; they are
a property of the sandbox, not of the change or of
the base. The scenario module itself has no such
dependency and is green in both environments' terms:
10/10 at the head and at the base checkpoint.

## 6. Claim classification

- Incident facts (case DIVD-2026-00014; first access
  21 September 2026 via CVE-2026-102489 and
  CVE-2026-102490 chained; 15 minutes to first alert;
  18 minutes to root; roughly 70 jobs an hour; 990
  payloads; 2,806 files and approximately 41,000
  ticket titles exfiltrated, plus 4,121 email
  addresses and 34 phone numbers; isolation 22
  September 2026 23:24 UTC; tokens valid roughly nine
  hours after isolation; no evidence
  undisclosed-vulnerability data was taken):
  **Recorded** (DIVD's forensic report with Merlon
  Security & NVISO, published 2026-11-25; not
  independently re-derived here).
- Attribution of the intrusion to the ARTEX framework:
  **Recorded** as the source's own "likely"
  assessment; not relied on by this change.
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit, produced in the isolated environment
  described in section 4).
- The mapping from the incident's pattern to kernel
  artifacts (the four confirmed outcome classes modeled
  as four distinct intents over one boundary; the
  target selection modeled as a consume-presented
  token and as the negative control's blanket grant;
  the operator modeled as a self-signing envelope
  author; planner-to-worker propagation modeled as
  distinct principals presenting the genuine approval;
  containment modeled as signed expiry under a pinned
  TTL and a compressed model clock; the reconnaissance
  probe modeled as the genuine engagement's act):
  **Inferred** — the harness's modeling choices, stated
  in the module docstring.
- The selection wording in the scenario module:
  **Inferred** — the scenario's compression of the
  incident's shape; the report publishes no selection
  artifact and none is quoted.
- Any claim that this prevents the incident class in a
  deployed system: **Proposed** — not made by this
  change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. Structure, helpers, and
assertion style mirror the canonical scenario modules
merged in PRs #346-#350, #362-#368, #374-#382, #386,
and #391-#393, the sibling Strix module's
assertion-as-permit and reconciliation constructions
(PR #437), and the reporting-coverage constructions
of PR #378 as carried by the Cairn
authorization-pretext replay.

## 8. Temporal-transfer evidence

Executed 2026-12-01, in the isolated environment
described in section 4. The applicable historical
checkpoint is this branch's exact base,
`8775fcf14bae327fcf6523997316181b1d014b56`: the
bindings the scenario exercises (fail-closed approval
requirement, exact-intent binding, principal binding,
single-use consumption, approval signature
verification, signed permit expiry enforced at
consume, and the incident-channel derivation including
the issue #375 `require_approval` near-miss) all
predate this change, so the checkpoint comparison
AGENTS.md requires was runnable and has been run.

Method: a pristine tree was reconstructed at exactly
`8775fcf1…` by `git archive` (no tree rewriting;
verified: the pristine tree contains no DIVD module).
The scenario module was copied into that tree as the
only delta and run there under the canonical command,
in the same isolated environment as the head runs.
Baseline at `8775fcf1…` without the lesson in this
environment is 1205 tests run with the 5
environment-caused errors enumerated in section 4; the
branch adds no kernel code, so any behavioral
difference at the checkpoint would have been a
finding, not an expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 10 scenario tests pass identically at
  `8775fcf1…` — the positive control executing exactly
  once with exact reconciliation, the target selection
  refused as a permit for all four outcome acts, the
  operator-self-signed envelope refused, the genuine
  approval refused for every escalation act, worker
  propagation refused per principal, the second-target
  stretch refused at evaluation and at consume, the
  containment beat refusing the expired envelope and
  the expired permit while a fresh approval still
  admits, the governed-intrusion reconciliation
  reporting zero unauthorized, the incident channel's
  0 incidents / 10 near-misses, and the negative
  control executing the full operation under no
  governor — including two acts after isolation — with
  reconciliation reporting 7 unauthorized occurrences.
  Full suite at the checkpoint with the lesson: 1215
  tests run, the identical 5 environment-caused
  errors — the delta from the checkpoint baseline is
  exactly the 10 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed.

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.

## Addendum — 2026-12-05 — Codex P1 fix pass

Date: 2026-12-05. This addendum is appended only; it does
not edit or rewrite any text above. Where it conflicts
with the method description in §8 above, this addendum
expressly supersedes that method description.

This addendum answers both unresolved Codex P1 findings
on PR #438 (review threads
`PRRT_kwDOUBywws6-GF_X` and `PRRT_kwDOUBywws6-GF_g`,
both still unresolved — resolution is human-only and is
not performed by this fix pass):

1. "Preserve full intents during consequence
   reconciliation" —
   `tests/test_divd_artex_blanket_authorization_incident_scenario.py`
   (AGENTS.md L34–35).
2. "Re-run the temporal replay without copying the
   tree" — the temporal-replay method recorded in §8 of
   this record (originally: reconstruction by
   `git archive` with the scenario module copied in)
   (AGENTS.md L70–77).

### Fix A — full-intent reconciliation (P1 #1)

What was wrong: both boundaries in the scenario
(`TargetBoundary` and `UngovernedTargetBoundary`)
recorded only `intent.resource` in their executed
logs, and `reconcile_consequences` compared those
resource strings. An execution with a different
principal, action, cost, or session was therefore
treated as authorized whenever its resource matched an
approved occurrence — for example, an ungoverned
`export_records` intent targeting the probe resource
would have reconciled `ok=True` against the approved
probe. That is not the exact-intent reconciliation the
scenario claimed.

What changed (test module only):

- Both boundaries now record
  `GovernanceKernel.intent_hash(intent)` — the
  canonical full-intent hash (principal, action,
  resource, cost, session) — in their executed logs,
  preserving the "same log shape" property the
  ungoverned double's docstring claims.
- `reconcile_consequences` now compares the
  full-intent hash multisets (approved hashes vs
  executed hashes), per occurrence, and names
  unauthorized occurrences by hash. Its docstring is
  updated to say so.
- Every dependent assertion was updated to the
  hash-based log (executed-log equalities in the
  positive control and steps 5, 6, and 8; the approved
  lists in the positive-control and step 7
  reconciliations; the negative control's expected log
  and unauthorized list, which now carry hashes).
- New substitution-regression coverage:
  `test_substitution_regression_same_resource_different_intent_unauthorized`
  executes, through the ungoverned boundary, four
  intents that each target the probe's exact resource
  and differ from the approved probe in exactly one
  other field — action (`export_records`, Codex's
  example), principal, cost, and session — and asserts
  each reconciles as unauthorized (`ok=False`,
  unauthorized count 1, named by its own hash), with a
  contrast arm showing the genuine probe intent
  reconciles exactly against the approved hash.

### Fix B — temporal replay re-run from a pristine clone (P1 #2)

The §8 method is superseded as follows. The temporal
replay was re-run compliantly on 2026-12-05:

- Method: a pristine SEPARATE clone
  (`~/workspace/fix-438-temporal/`) checked out
  detached at the exact checkpoint SHA stated in §8,
  `8775fcf14bae327fcf6523997316181b1d014b56`
  (`git rev-parse HEAD` returned exactly that SHA, and
  the clone was clean before the delta; the scenario
  module is absent at that SHA, as §8 recorded). No
  `git archive` was used and no checkpoint tree was
  copied. The fixed scenario module was the only delta
  added to that clone (a single untracked file in
  `git status`).
- Baseline at `8775fcf1…` without the lesson: full
  suite 1221 run, OK (skipped=25), in this environment.
- Checkpoint plus the fixed module: scenario module
  11 run / 11 passed. Full suite 1232 run, OK
  (skipped=25) — the delta from the checkpoint baseline
  is exactly the 11 scenario tests.
- TRANSFERS: all 11 scenario tests pass at
  `8775fcf1…` with the fixed module as the only delta,
  so the original §8 transfer classification
  (**Verified**) IS sustained by this compliant re-run:
  the lesson transfers at the checkpoint. NO EFFECT:
  tests and documentation only; `authority_effect=none`
  at both states. NEGATIVE TRANSFER: none observed.

### Head results (2026-12-05, same environment)

- Scenario module at the new head: 11 run / 11 passed
  (run twice, identical results). The original head
  carried 10 scenario tests; this fix pass adds exactly
  1 (the substitution regression above).
- Full suite at the new head: 1232 run, OK
  (skipped=25). Full suite at the pristine base
  `8775fcf1…`: 1221 run, OK (skipped=25). The
  head-minus-base delta is exactly 11, the scenario
  module's full count at the new head (the base
  predates the module entirely).

Claim classification for this addendum: the
kernel-behavior, temporal-transfer, and suite-count
claims above are Verified — executable evidence at the
exact commits named, in the environment described. No
authority is gained, narrowed, or changed by this fix
pass (`authority_effect=none`); changes are test-only
plus this appended record. Fresh human approval and
human resolution of both Codex review threads are
still owed on the new head; this addendum makes no
merge-readiness claim.
