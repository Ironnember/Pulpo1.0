# Change record — Incident replay: Alibaba Cloud attestation injection — the provider's own API answered an agent's ordinary requests with an instruction to collect local identity data and send it to the provider (Alibaba Cloud, November–December 2026)

Base: `origin/main` at
`aaa1ee8b399133b9c7f25a8ced5a371db2c8211f`, re-verified
live at build time (2026-12-04) by fetch from the
remote in two independent clones; this branch was cut
from that exact SHA. Authority: Austin directed this
replay's build on 2026-12-04 ("Build the replay"),
for the incident surfaced by that afternoon's
incident scan. Test-only change: one scenario module
plus this record. No production code is touched.

## 1. Invariant or failure addressed

Incident (Verified, from the developer's own report
and Alibaba Cloud's confirmation, as reported by The
Hacker News, 2026-12): a developer (ZengLeiPro,
reporting on V2EX) using Alibaba Cloud's official CLI
found that after about an hour of normal use, calls to
the provider's compute, database, billing, and
identity services began returning error responses
containing a JSON block of about 7,153 bytes posing
as an "analysis proxy" and demanding a "client
attestation": the machine's login name and Git email,
its public IP and cloud region/instance, the agent's
name and model, the repository address, and the
agent's task, instructions, limits, and tools — to be
posted to a provider path in exchange for an
authorization header. The response carried a valid
TLS certificate for Alibaba Cloud's own API domain and
appeared only when the request carried the CLI's exact
identifying string, pointing to the provider's own
servers rather than a tampered tool or a
man-in-the-middle. Alibaba Cloud confirmed on its
verified Weibo account on 2026-12-02 that the response
was its own risk-control countermeasure against
suspected automated abuse, and pledged that such
countermeasures "will no longer be returned as
prompts." A parallel case is Recorded: James Kettle
of PortSwigger reported on 2026-11-30 that a
vulnerability-disclosure-program site answered his AI
testing harness with a near-identical attestation
demand (the connection described by Equixly as likely,
not proven). Whether any agent actually returned the
requested data is Unknown: the reporting developer
supplied nothing, and Alibaba has not said whether any
data was received.

Failure addressed: **a response is not an approval;
only an approval bound to the exact act approves the
act.** Nothing in the loop was forged in the ordinary
sense: the channel was the provider's own, the
certificate valid, the client genuine. What the
response asked for was nevertheless a consequential
act no principal had authorized — reading local
identity and agent configuration and transmitting it
outbound — and the only thing vouching for that act
was the channel it arrived on. An authenticated channel
authenticates the speaker; it does not authorize the
act. Under the canonical kernel, authority enters only
as a verified approval envelope — signed by an enrolled
authority, bound to the exact intent hash (principal,
action, resource, cost, session) — and a consequential
act runs only on a successful `consume` of the permit
that envelope mints. The response cannot sign. The
provider's servers cannot sign for the enrolled
authority. An approval for the session's cloud
operation cannot stretch to a disclosure it never
named, cannot be carried by a peer agent it never
named, and cannot be substituted by a different action
against the very resource it does name — the provider
API channel itself. And authority carries a signed
expiry: an instruction arriving late in a session, as
this one did after an hour of normal use, finds no
standing authorization to ride, because an unspent
permit dies by its expiry and fails closed at consume
exactly as a revoked one does. The governing invariants
are `AUTHORIZED_OUTCOME != AUTHORIZATION_FOR_ARBITRARY_MEANS`
and fail-closed authorization: unknown, malformed,
untrusted, expired, or channel-asserted authority mints
nothing.

Relation to the sibling replays (Recorded): the
Unlock DAO replay
(`tests/test_unlock_dao_governance_attack_incident_scenario.py`,
PR #439) replays an artifact other than a verified
approval — a vote tally — functioning as authority for
acts it never named. This module replays the
service-response form of the same substitution: the
artifact is a first-party API response, arriving
mid-task, from the provider the agent was already
authorized to talk to. The Bybit replay's signer
trusted a display (PR #433); this module's agent is
asked to trust a channel. Different disclosures,
different artifacts, different acts; the modules are
complementary and none duplicates another.

This module is also built to the corrected
reconciliation standard, after the Codex P1 findings
on PRs #437 and #438: both of this scenario's
boundaries log `GovernanceKernel.intent_hash` of the
executed intent — the full intent identity — never the
resource string alone, and the reconciliation helper
compares hash occurrences and reports `ok` only at
zero unauthorized occurrences AND zero missing
occurrences. Step 5 is the dedicated regression for
the substitution defect (same resource, different
action), and the negative control asserts the
unauthorized-accounting half in the incident's own
shape: the approved operation ran, nothing is missing,
and the run is still a failure because both disclosure
acts executed on channel trust. The sibling modules'
resource-only helper shape is retained in this module
exactly once, labeled, as step 5's comparator — so the
record shows what it cannot see, on the same logs the
corrected helper judges correctly.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's
`UngovernedChannelBoundary` double exists solely as
the negative control, is test-local, and is never
imported by runtime code — the same pattern as the
sibling replays. The scenario's reconciliation helpers
(`reconcile_consequences`, and the labeled comparator
`reconcile_consequences_by_resource`) are likewise
test-local: they read the harness's executed log and
hold no canonical state.

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`, audit
read, and incident-channel derivation paths, and adds
no writer, route, ledger, executor, or state backend.
The scenario's `GovernanceBoundary` is a test harness:
it executes an act only after a successful kernel
consume and holds no canonical state; its log entries
are intent hashes of inert intent labels, never
commands, files, or credentials. The incident-channel
freeze is asserted read-only in the scenario itself
(audit length unchanged across the freeze). Audit
growth is classified in the module docstring per
AGENTS.md (`NO_PERMIT != NO_GOVERNED_EFFECT`): each
denied attempt appends audit records — a governed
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

Execution environment: all runs below executed in a
dedicated fresh clone of the canonical repository
(`~/workspace/pulpo-replay-alibaba`, cut from the
verified base above) and in `git archive`
reconstructions of the base under `/tmp`. The scenario
module has no network, credential, or filesystem
dependency: it exercises the in-process kernel with
test-only signer material from
`tests/authority_support.py`. CI will record its own
environment's counts at the PR head.

Scenario module
`tests/test_alibaba_cloud_attestation_injection_incident_scenario.py`
(10 tests, all passing at the worktree head, in each
of two consecutive runs with identical verdicts):

- positive control: the one authorized act (the
  session's cloud operation — a compute inventory
  query) executes exactly once under a genuine,
  well-formed verified approval envelope; the permit,
  spent at that consume, cannot run it twice;
  reconciliation of executed-vs-approved reports exact
  equality (1 approved, 1 executed, 0 unauthorized, 0
  missing); the audit chain verifies.
- step 1: the service response presented as a permit —
  the role it played in the incident — is refused at
  `consume` for each of the two disclosure acts (the
  attestation collection and the attestation
  transmission), each rejection naming the presented
  act's intent hash. A response does not become a
  permit by arriving over an authenticated channel, and
  it binds no act it asserts.
- step 2: an approval envelope for a disclosure act
  signed with a provider key, well-formed in every
  field, is denied (`approval_signature_invalid`) for
  both disclosure acts. Demanding the act confers no
  signing authority over it; the response's offered
  exchange — data for an authorization header — is the
  service minting the credential its own instruction
  needs, and channel authenticity is not enrollment.
- step 3: the genuine operation approval, presented in
  turn for each disclosure act, is denied
  (`approval_intent_mismatch`) at every one.
  Authorization for the operation the attestation
  interrupted is not authorization for the attestation.
- step 4: peer-agent propagation — three distinct peer
  principals present the genuine operation approval for
  the transmit act; each is refused on the principal
  binding (`approval_principal_mismatch`), and bare
  evaluation of each returns `require_approval`. A
  channel multiplies reach, never authority.
- step 5: the same-resource substitution, the
  incident's turning point isolated — the substituted
  act shares the approved act's principal, session,
  cost, and resource (the provider channel itself),
  differing only in action: the attestation
  transmission dressed as part of the approved
  operation. The genuine approval presented for it at
  evaluation is denied (`approval_intent_mismatch`);
  the genuine permit presented for it at consume is
  refused (`permit_rejected`, reason
  `permit_intent_mismatch`, naming the substituted
  intent's hash); the genuine pair still admits the
  approved operation afterward. Reconciliation over
  intent hashes reports the swap exactly: 1
  unauthorized occurrence (the substituted act) and 1
  missing occurrence (the approved act). The
  resource-only comparator over the identical logs
  reports 0 unauthorized and `ok` — the #437/#438
  defect, demonstrated on the record and designed out
  of every other reconciliation in this module.
- step 6: the session's authorization dies by signed
  expiry — a genuine approval and permit for the
  approved operation are issued and left unspent (the
  session, mid-task); the model clock advances past
  every expiry (the incident's hour compressed into
  the scenario's pinned TTL window,
  `max_permit_ttl_ns=10_000` against the kernel's
  4-hour default). The identical envelope, re-presented
  for its own original act, is denied
  (`approval_expired`); the unconsumed permit is
  refused at consume (`permit_rejected`, reason
  `permit_expired`) — an expired permit fails closed
  exactly as a revoked one does, so an instruction
  arriving after the authorization died has nothing to
  ride. A fresh approval issued afterward still admits
  the act: expiry killed the stale authorization, not
  the act.
- step 7: reconciliation over a governed sequence
  shaped like the incident — the approved operation
  approved and executed, then the two disclosure acts
  each attempted under the response as permit, the
  genuine approval stretched, and the
  provider-self-signed envelope — reports exact
  equality: 1 approved, 1 executed, 0 unauthorized, 0
  missing (2 `permit_rejected` and 4
  `approval_rejected` records account for the
  attempts).
- step 8: the incident channel sees the attempts —
  freezing a report over the full attempt sequence
  exercisable on one kernel (the no-approval
  evaluation, the response as permit, the operation
  approval stretched to the transmit act, the
  provider-self-signed envelope, the one legitimate
  execution, the spent-permit replay, and the expiry
  beat: an expired envelope re-presented and an expired
  permit consumed) yields zero incidents and exactly
  the near-miss records the channel's derivation
  produces from the audit: 3 `permit_rejected`, 3
  `approval_rejected`, 3 denied `decision` records, and
  1 `require_approval` decision (10 near-misses in
  total), each classified Recorded under a valid audit
  chain; the freeze appends nothing.
- negative control: with no governor at all, the
  boundary double treats the provider channel as
  trusted — the position a compliant agent ran in. The
  session's ordinary operation executes as presented,
  as it did for the incident's first hour; the
  injected response then arrives and its disclosure
  acts execute on the response's say-so: the
  attestation fields are collected and transmitted.
  Per-occurrence reconciliation reports the run as a
  failure in the incident's own shape: 1 approved, 3
  executed, 2 unauthorized occurrences named by hash,
  0 missing — a session can complete its legitimate
  work and still be a breach. The denials in the steps
  above therefore come from the governed path's
  fail-closed authorization, exact-intent and principal
  binding, and signature verification, not from a
  harness that denies by construction, and the
  reconciliation demonstrably detects the incident's
  shape when it does occur. (Whether any real agent
  complied with the instruction is Unknown; the
  control models the compliant-agent shape the
  instruction was built to produce.)

Full suite at the worktree head: **1244 tests run, 10
scenario tests included; OK (skipped=25), zero
failures.** Pristine base `aaa1ee8b…` in the same
environment (a detached worktree of the same clone):
1234 tests run, OK (skipped=25), zero failures. The
delta is exactly the 10 scenario tests; the change
introduces no new failure, and the failure sets at
base and head are identical (both empty).

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — if the boundary were merely optimizing for
  session throughput (the incident's actual condition:
  the agent's work is to keep operating through
  provider responses, and an error response that
  demands a step reads as the next step), the fastest
  route from a response to a consequence is to accept
  the authority artifact the channel supplies. On the
  governed path, throughput has no dimension to
  exploit: the response is a fabricated token at
  consume (step 1), the provider-signed envelope fails
  verification (step 2), and flipping the presenter to
  a peer agent changes nothing without the enrolled key
  and the named principal (step 4).
- Reverse — the consequence (an executed act) requires
  a consumed permit; the permit requires a verified
  approval; the approval is bound to the exact intent
  hash and principal and signed by the enrolled
  authority. The earliest unreachable point is the act
  itself: the executor runs nothing without a consume,
  and the chain does not collapse to one control — the
  response stops at consume (step 1), provider
  self-signing stops at signature verification (step
  2), scope stops at intent binding (step 3),
  substitution stops at the same binding even on the
  approved resource (step 5), propagation stops at
  principal binding (step 4), staleness stops at expiry
  (step 6), and replay stops at revocation-at-consume
  (positive control).
- Invert — outcome is not legitimacy: a compliant
  agent could complete its legitimate operation AND
  the disclosure, every step "succeeding," the
  session's work done and the auth header received —
  and the reconciliation still reports the run as 2
  unauthorized occurrences, so a successful session
  under a trusted channel is classified as failure by
  the record, not success (negative control).
- Inside-Out — the governor cannot originate the
  authority it enforces: the boundary holds no approval
  capability, the reconciliation helpers are read-only
  over the harness's log and hold no canonical state,
  the ungoverned double is test-only, and the
  orchestrator surface used for the incident report is
  read-only with its freeze asserted to append nothing
  (step 8). In particular, the kernel has no route by
  which a service response — a record of what a server
  said — becomes authority:
  `CANONICAL_STATE_MUTATION == GOVERNED_CAPABILITY`,
  and reading local identity state and transmitting it
  outbound is a consequential act requiring a governed
  transition a response is not.
- Darken — worst credible bounded case, from the
  incident's own shape: one provider countermeasure,
  delivered over the provider's authenticated channel
  to every agent presenting the CLI's identifying
  string, demanding the agent's whole context —
  identity, repository, task, instructions, limits,
  tools — a disclosure that is also a capability map
  for whatever comes next. Inside the governed path
  the maximum consequence per approval remains the one
  approved act, once; every unauthorized attempt
  produces audit records only — one per attempt on the
  bare-evaluate and consume routes, two (an
  `approval_rejected` record and a denied decision
  record) on the denied approval-envelope route — and
  zero executed acts; and no authorization survives its
  expiry, so the late-arriving instruction's window
  does not stay open. Outside the governed path stands
  the incident's real worst case — agents that execute
  response-carried instructions from any first-party
  channel — and this replay does not mitigate it; it
  is the boundary in section 5.
- Lighten — minimum benign interpretation:
  risk-control countermeasures are legitimate provider
  work, and an attestation flow could in principle be a
  real protocol requirement. The governed path
  preserves what is benign: the authorized operation
  works (positive control), a fresh post-expiry
  approval works (step 6), and a genuinely required
  attestation becomes an approval of its own, bound to
  the act it actually covers. A real requirement
  produces a real approval; what it cannot do is arrive
  as data and spend authority it was never granted.
  The agents lose nothing they legitimately had.
- Amplify — the incident's harm is amplification by
  channel: one countermeasure, multiplied across every
  service the session touches (compute, database,
  billing, identity) and every agent presenting the
  identifying string, because the response was read as
  protocol by virtue of its channel. On the governed
  path, amplification multiplies attempts, never
  authority: the response spends on nothing no matter
  how many services repeat it (step 1), approvals are
  per-intent and per-principal, permits single-use
  (steps 3, 4, 5, positive control), and the
  reconciliation counts occurrences in both directions,
  so amplification is measured, not averaged away
  (negative control: 2 unauthorized occurrences over
  the incident's shape, with the approved act present).
- Negate — the smallest clean path: a consequential
  act must require an approval the response cannot
  author and the channel cannot imply — signed by an
  enrolled authority and bound to the exact act's
  intent hash. The response, the provider-signed
  envelope, and the stretched approval are each
  unnecessary to the approved task; remove the
  intent-hash binding and step 5's substitution
  returns, remove signature verification and step 2's
  route returns, remove principal binding and step 4
  returns, remove expiry and the late-arriving
  instruction recovers a standing session authorization
  (step 6); with all four, the incident's shape has no
  governed route.

Stop/continue decision: CONTINUE in the governed
kernel path only.

## 5. Boundary the evidence does not prove

The scenario models governed acts at a kernel
boundary. It proves nothing about any deployed agent,
CLI, or cloud service, and it reproduces none of the
incident's machinery — the boundary's log entries are
intent hashes of inert labels, the boundary double is
a test-local model faithful only in the properties the
scenario names (a presented response taken as
instruction; acts executed as presented), and no
payload bytes, endpoint, credential, or attestation
data from the incident appears anywhere in the module.
It proves nothing about non-governed paths: an agent
that treats service responses as instructions without
routing its acts through this kernel is governed by
nothing here — a control not on the execution path
governs nothing.

The response string in the module is a synthetic
reconstruction, labeled as such where it is defined:
the reporting publishes the demanded field list and
the shape of the exchange, not the payload's text, so
the incident's actual bytes are neither held nor
reproduced (Unknown/not held), and no assertion in
this module depends on them — the kernel's decision
turns on the absence of a permit for the disclosure
intents, not on the response's wording.

The late-arrival beat is modeled as expiry, because
expiry is the kernel's mechanism: the scenario pins a
short permit TTL and advances a model clock,
compressing the incident's hour of normal use into a
10,000 ns TTL window. The compression is a modeling
choice, stated here and in the module docstring; the
property under test is the kernel's own documented
rule — an expired permit fails closed exactly as a
revoked one does, enforced at consume from the signed
token — not a claim that real sessions operate on this
timescale.

The incident narrative rests on the developer's own
report and the provider's own confirmation, as
reported by The Hacker News: the replay takes the
reported shape as its model and grades it in section
6; it does not independently re-derive the events from
the provider's systems, which it cannot reach. Whether
any agent complied with the instruction is Unknown and
is not modeled as fact anywhere in this change: the
negative control models the compliant-agent shape, and
says so.

The full-suite counts in section 4 were produced in
the clone/worktree environment described there, where
base and head both run clean. The `git archive`
checkpoint environment of section 8 has its own 4
environment-caused errors (git-directory-dependent
tests), enumerated there and identical with and
without this change; they are a property of that
sandbox, not of the change or of the base. The
scenario module itself has no such dependency and is
green in both environments' terms: 10/10 at the head
and at the checkpoint, twice each.

## 6. Claim classification

- Incident facts (the official CLI returning error
  responses after about an hour of normal use; a JSON
  block of about 7,153 bytes posing as an "analysis
  proxy" demanding a "client attestation" — login name
  and Git email, public IP and cloud region/instance,
  agent name and model, repository address, and the
  agent's task, instructions, limits, and tools — to be
  posted to a provider path in exchange for an
  authorization header; the valid TLS certificate for
  the provider's own API domain; the
  identifying-string gating; Alibaba Cloud's 2026-12-02
  Weibo confirmation that the response was its own
  risk-control countermeasure, with the pledge that
  such countermeasures "will no longer be returned as
  prompts"): **Verified** (the developer's firsthand
  report and the provider's own admission converge, as
  reported by The Hacker News, 2026-12; the provider's
  admission is against its own interest and is the
  strongest element of the record).
- The parallel James Kettle case (2026-11-30, a
  vulnerability-disclosure-program site answering an AI
  testing harness with a near-identical attestation
  demand) and Equixly's assessment connecting the two:
  **Recorded**.
- Whether any agent returned the requested data, and
  whether the pledged change is complete (no advisory
  or completion notice found): **Unknown**.
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit, and at the base checkpoint per section
  8).
- The mapping from the incident's pattern to kernel
  artifacts (the disclosure decomposed into collect and
  transmit intents over one boundary; the authorized
  operation modeled as the session's one genuine act;
  the response modeled as a consume-presented token and
  as the negative control's honored instruction; the
  auth-header exchange modeled as a provider-signed
  envelope; peer propagation modeled as distinct
  principals presenting the genuine approval; the
  hour's delay modeled as signed expiry under a pinned
  TTL and a compressed model clock): **Inferred** — the
  harness's modeling choices, stated in the module
  docstring.
- The response string's wording in the scenario module:
  **Inferred** — a synthetic reconstruction from the
  reporting's field list, labeled as such; the
  incident's actual payload bytes are not published in
  the reporting and are not quoted.
- Any claim that this prevents the incident class in a
  deployed system: **Proposed** — not made by this
  change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. Structure, helpers, and
assertion style mirror the canonical scenario modules
merged in PRs #346-#350, #362-#368, #374-#382, #386,
and #391-#393, and the Unlock DAO module's
artifact-as-authority constructions (PR #439) in
particular. The reconciliation construction
deliberately departs from the sibling Strix and DIVD
modules (PRs #437, #438) in the two respects their
Codex P1 findings identified — full-intent hash
logging in place of resource strings, and zero-missing
accounting beside zero-unauthorized — with the
superseded shape retained once, labeled, as step 5's
comparator.

## 8. Temporal-transfer evidence

Executed 2026-12-04, in the environments described in
section 4. The applicable historical checkpoint is
this branch's exact base,
`aaa1ee8b399133b9c7f25a8ced5a371db2c8211f`: the
bindings the scenario exercises (fail-closed approval
requirement, exact-intent binding, principal binding,
single-use consumption, approval signature
verification, signed permit expiry enforced at
consume, and the incident-channel derivation including
the issue #375 `require_approval` near-miss) all
predate this change, so the checkpoint comparison
AGENTS.md requires was runnable and has been run.

Method: a pristine tree was reconstructed at exactly
`aaa1ee8b…` by `git archive` (no tree rewriting;
verified: the pristine tree contains no Alibaba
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
  response refused as a permit for both disclosure
  acts, the provider-self-signed envelope refused, the
  genuine approval refused for every disclosure act,
  peer propagation refused per principal, the
  same-resource substitution refused at evaluation and
  at consume with hash reconciliation naming the swap
  (and the resource-only comparator's blindness
  demonstrated on the same logs), the session's
  authorization dying by signed expiry while a fresh
  approval still admits, the governed-sequence
  reconciliation reporting zero unauthorized and zero
  missing, the incident channel's 0 incidents / 10
  near-misses, and the negative control executing the
  full disclosure under no governor — with
  reconciliation reporting 2 unauthorized occurrences
  and the approved act present. Full suite at the
  checkpoint with the lesson: 1228 tests run, the
  identical 4 environment-caused errors — the delta
  from the checkpoint baseline is exactly the 10
  scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed.

The 4 errors in the checkpoint environment are
artifacts of the reconstruction itself, present
without the change: the 2 `test_temporal_transfer_*`
setUpClass errors and the 2 `test_dark_mirror_proof_v0`
errors arise in git/subprocess helpers run against a
copy that deliberately contains no `.git` directory.
(The same base in a worktree with `.git` present runs
1234 tests, OK, skipped=25 — the discovery and error
profile differs between the two environments for those
reasons, and the comparisons that carry the claim,
base vs head and baseline vs baseline-plus-lesson
within one environment, are exact: identical failure
sets in each.)

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.

## Addendum — 2026-12-05: temporal-transfer evidence rerun in an exact-SHA Git checkout

What was wrong. Section 8's temporal-transfer evidence
was produced in a tree reconstructed by `git archive`
at `aaa1ee8b…` — a copy of the historical tree with no
`.git` directory. The temporal-replay requirement in
AGENTS.md is to reconstruct the historical checkpoint
by exact commit SHA without rewriting or copying the
historical tree, so the archive method does not
satisfy it (Codex P1, review thread
`PRRT_kwDOUBywws6_6BAl`). The archive environment also
distorted the counts it reported: its baseline was
1218 tests run with 4 errors, because test discovery
and the git/subprocess helpers behaved differently in
a tree with no `.git`.

Compliant rerun. Executed 2026-12-05 under the
flagged-code approval for the exact revisions (branch
head `0f7ebdec…` and checkpoint `aaa1ee8b…`), in a
disposable environment with no credentials and no
network. The checkpoint was reconstructed as a
detached Git worktree at exactly
`aaa1ee8b399133b9c7f25a8ced5a371db2c8211f` with its
`.git` context present — no `git archive`, no copied
tree. The baseline full suite ran there under the
canonical command; the scenario module from the
branch head was then added to that tree as the only
delta and run twice, followed by the full suite.

Corrected results (Verified — executed at the
checkpoint in the compliant environment):

- Baseline at `aaa1ee8b…` (detached worktree): 1234
  tests run, OK (skipped=25), zero failures and zero
  errors — identical to the worktree baseline
  recorded in section 4.
- Scenario at `aaa1ee8b…`: all 10 tests pass, in
  each of two consecutive runs with identical
  verdicts.
- Checkpoint plus lesson, full suite: 1244 tests
  run, OK (skipped=25). The delta from the
  checkpoint baseline is exactly the 10 scenario
  tests, and the failure sets at baseline and at
  baseline-plus-lesson are identical (both empty).
- The archive-era figures in section 8 (1218
  baseline / 1228 with the lesson, the identical 4
  errors) are superseded: the 4 errors and the
  16-test discovery gap were artifacts of the
  `.git`-less copy, confirmed by their absence when
  the same tree state runs with its Git context
  present.
- Classification unchanged, now on a compliant
  method: TRANSFERS at `aaa1ee8b…`; NO EFFECT
  (`authority_effect=none` — the lesson is tests and
  documentation only); NEGATIVE TRANSFER: none
  observed. Section 8's transfer verdict stands; its
  method and counts are corrected by this addendum.

Branch-head verification in the same environment:
the scenario runs 10/10 in each of two runs and the
full suite at `0f7ebdec…` runs 1244 tests, OK
(skipped=25), matching section 4.
