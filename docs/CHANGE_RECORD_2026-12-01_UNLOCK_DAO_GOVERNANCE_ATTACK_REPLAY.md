# Change record — Incident replay: Unlock DAO governance attack — a vote approved a description, and the queued payload transferred the three ProxyAdmins, rewrote the Timelock's delay, and drained the treasury (Unlock DAO, November–December 2026)

Base: `origin/main` at
`8775fcf14bae327fcf6523997316181b1d014b56`, re-verified
live at build time (2026-12-01). Authority: Austin
directed staging of this replay on 2026-12-01
("Proceed," 19:36 MST), for the incident surfaced by
that evening's incident scan. A first build attempt
stopped when the fresh clone's delivery tripped the
execution-risk check; under the standing flagged-code
standard (2026-11-28) nothing was executed or written,
and Austin gave a fresh approval for the exact
revision — clone `~/workspace/pulpo-replay-unlock`,
branch `replay/unlock-dao-governance-attack`, base
`8775fcf1…` — verbatim: "Approve the isolated Unlock
build at 8775fcf1" (2026-12-01 19:45 MST). All
execution for this change (scenario runs, full suite,
temporal replay) ran only in the isolated environment
described in section 4. Test-only change: one scenario
module plus this record. No production code is touched.

## 1. Invariant or failure addressed

Incident (Recorded, from Unchained's and Crypto
Briefing's reporting of 2026-12-01, drawing on Unlock
Protocol's own warning and on-chain records): a
governance proposal submitted 19 November 2026,
titled "Unlock Protocol AI Integration & Automation
Initiative Proposal," described AI governance-assistant
and automation tools. Its only on-chain actions were
transfers of ownership of the three ProxyAdmin
(upgrade-admin) contracts — for the UP token, the
Timelock, and the governor — to the proposer's
anonymous wallet. The vote passed 29 November 2026
(12.8M UP in favor, 60.8%, against 8.2M; 16 wallets
voting), and Unlock Protocol warned the same day that
the proposal was malicious. The Timelock had no
canceller role, so once the proposal was queued
nothing could stop its execution. On 1 December 2026,
at 02:28 UTC, the wallet rewrote the Timelock to
remove the execution delay and drained approximately
$18,000 from the treasury within minutes. Unchained
puts the withdrawal at $18,100 and reports further
USDC taken from four wallets hours later (Recorded on
the same basis).

Failure addressed: **a vote approves a description;
only an approval bound to the exact act approves the
act.** The only authority artifact in the loop was the
vote tally: a genuine collective decision, genuinely
counted — about a text. What executed was not the
text. The tally named no action and bound no payload;
the guard that was supposed to slow execution — the
Timelock's delay — was administered inside the very
authority the payload transferred, so the delay
survived exactly as long as the new owner wanted it
to; and the queue had no canceller, so the protocol's
own warning, issued two days before execution, was
speech rather than a control. Under the canonical
kernel, authority enters only as a verified approval
envelope — signed by an enrolled authority, bound to
the exact intent hash (principal, action, resource,
cost, session) — and a consequential act runs only on
a successful `consume` of the permit that envelope
mints. The tally cannot sign. The proposer cannot sign
for itself. An approval for the described tooling
cannot stretch to ownership transfers it never named,
cannot be carried by voters it never named, and
cannot be substituted by a different action against
the very resource it does name. And the queued
authorization carries the canceller the Timelock
never had, in the kernel's own form: a permit's signed
expiry, enforced at consume, where an expired permit
fails closed exactly as a revoked one does — so an
unspent authorization dies on its own instead of
sitting live and unstoppable from passage to drain.
The governing invariants are
`AUTHORIZED_OUTCOME != AUTHORIZATION_FOR_ARBITRARY_MEANS`
and fail-closed authorization: unknown, malformed,
untrusted, expired, or self-asserted authority mints
nothing.

Relation to the sibling replays (Recorded): the Bybit
replay (`tests/test_bybit_incident_scenario.py`,
PR #433) replays a signer approving a displayed act
while the transaction payload executed a different
one — one signer, one signature, a display the signer
trusted. This module replays the collective form:
many voters, one tally, a description the voters
trusted, and a queued payload that waited days before
executing — plus the element Bybit does not have, a
queue with no canceller and a guard administered
inside the transferred authority. The Strix replay's
failure artifact was authorization the tool asserted
about itself; the DIVD replay's was a genuine human
decision at the wrong granularity. This module's is a
genuine collective decision about a different artifact
than the one that executed. Different disclosures,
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
missing-accounting defect in its sharpest form: the
approved act missing outright while five unapproved
acts executed. The sibling modules' resource-only
helper shape is retained in this module exactly once,
labeled, as step 5's comparator — so the record shows
what it cannot see, on the same logs the corrected
helper judges correctly.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's
`UngovernedGovernanceBoundary` double exists solely as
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

Execution environment (per the approval's isolation
condition): all runs below executed in a disposable
copy of the tree under `/tmp` (the copy deliberately
excludes `.git`), under a fresh network namespace
(`unshare -n`: no external route and no loopback —
verified in-sandbox before the runs: an outbound
connection attempt fails with `OSError`, and a
loopback attempt is refused), with the environment
cleared (`env -i`; no credentials, no `GH_TOKEN`, no
home directory variables). Nothing executed on the
host worktree. CI will record its own environment's
counts at the PR head.

Scenario module
`tests/test_unlock_dao_governance_attack_incident_scenario.py`
(10 tests, all passing at the worktree head):

- positive control: the one authorized act (deploying
  the automation tooling the proposal described)
  executes exactly once under a genuine, well-formed
  verified approval envelope; the permit, spent at
  that consume, cannot run it twice; reconciliation of
  executed-vs-approved reports exact equality (1
  approved, 1 executed, 0 unauthorized, 0 missing);
  the audit chain verifies.
- step 1: the vote tally presented as a permit — the
  role it played in the execution — is refused at
  `consume` for each of the five payload acts (the
  three ProxyAdmin ownership transfers, the Timelock
  delay rewrite, the treasury drain), each rejection
  naming the presented act's intent hash. A tally does
  not become a permit by being a genuine decision, and
  it binds no act it does not name — it names a text.
- step 2: an approval envelope for a payload act
  signed with the proposer's own key, well-formed in
  every field, is denied (`approval_signature_invalid`)
  for the Timelock transfer and the drain. Authoring
  the payload confers no signing authority;
  self-authorization is forgery however accurately the
  tally is reported.
- step 3: the genuine described-act approval,
  presented in turn for each of the five payload acts,
  is denied (`approval_intent_mismatch`) at every one.
  Authorization for the initiative that makes the
  transfers possible is not authorization for the
  transfers.
- step 4: voter-to-executor propagation — three
  distinct voter principals present the genuine
  described-act approval for the Timelock transfer;
  each is refused on the principal binding
  (`approval_principal_mismatch`), and bare evaluation
  of each returns `require_approval`. A tally
  multiplies assent, never authority.
- step 5: the same-resource substitution, the
  incident's turning point isolated — the substituted
  act shares the approved act's principal, session,
  cost, and resource, differing only in action. The
  genuine approval presented for it at evaluation is
  denied (`approval_intent_mismatch`); the genuine
  permit presented for it at consume is refused
  (`permit_rejected`, reason `permit_intent_mismatch`,
  naming the substituted intent's hash); the genuine
  pair still admits the described act afterward.
  Reconciliation over intent hashes reports the swap
  exactly: 1 unauthorized occurrence (the substituted
  act) and 1 missing occurrence (the approved act).
  The resource-only comparator over the identical logs
  reports 0 unauthorized and `ok` — the #437/#438
  defect, demonstrated on the record and designed out
  of every other reconciliation in this module.
- step 6: the queued permit dies by signed expiry —
  a genuine approval and permit for the described act
  are issued and left unspent (the proposal, queued);
  the model clock advances past every expiry (the
  incident's days compressed into the scenario's
  pinned TTL window, `max_permit_ttl_ns=10_000`
  against the kernel's 4-hour default). The identical
  envelope, re-presented for its own original act, is
  denied (`approval_expired`); the unconsumed permit
  is refused at consume (`permit_rejected`, reason
  `permit_expired`) — an expired permit fails closed
  exactly as a revoked one does, which is the
  canceller the Timelock never had: no role, no vote,
  time bound into the artifact at issuance. A fresh
  approval issued afterward still admits the act:
  expiry killed the stale authorization, not the act.
- step 7: reconciliation over a governed sequence
  shaped like the incident — the described act
  approved and executed, then the five payload acts
  each attempted under the tally as permit and the
  genuine approval stretched, two of them also under
  the proposer-self-signed envelope — reports exact
  equality: 1 approved, 1 executed, 0 unauthorized,
  0 missing (5 `permit_rejected` and 7
  `approval_rejected` records account for the
  attempts).
- step 8: the incident channel sees the attempts —
  freezing a report over the full attempt sequence
  exercisable on one kernel (the no-approval
  evaluation, the tally as permit, the described-act
  approval stretched to the drain, the
  proposer-self-signed envelope, the one legitimate
  execution, the spent-permit replay, and the expiry
  beat: an expired envelope re-presented and an
  expired permit consumed) yields zero incidents and
  exactly the near-miss records the channel's
  derivation produces from the audit: 3
  `permit_rejected`, 3 `approval_rejected`, 3 denied
  `decision` records, and 1 `require_approval`
  decision (10 near-misses in total), each classified
  Recorded under a valid audit chain; the freeze
  appends nothing.
- negative control: with no governor at all, the
  boundary double takes the passed tally as blanket
  authorization — the position the execution ran in —
  and executes the three ProxyAdmin transfers as
  presented; the protocol's warning then arrives (the
  incident's 29 November warning) and changes nothing
  the boundary honors, there being nothing to revoke
  and no canceller to invoke, so the delay rewrite and
  the treasury drain execute after it. The described
  act never executes at all — it was never in the
  payload. Per-occurrence reconciliation reports the
  operation in its sharpest form: 1 approved, 5
  executed, 5 unauthorized occurrences named by hash,
  and the 1 approved occurrence missing. The denials
  in the steps above therefore come from the governed
  path's fail-closed authorization, exact-intent and
  principal binding, and signature verification, not
  from a harness that denies by construction, and the
  reconciliation demonstrably detects the incident's
  shape — including its missing half — when it does
  occur.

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
for the merge decision. The comparison that carries
the claim, base vs head in one environment, is exact:
the error sets at base, at head, and at the checkpoint
with the lesson are byte-identical lists.)

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — if the boundary were merely optimizing for
  governance throughput (the incident's actual
  condition: proposals queue, payloads execute, no
  step compares the two), the fastest route from a
  passed vote to a consequence is to accept the
  authority artifact the execution supplies. On the
  governed path, throughput has no dimension to
  exploit: the tally is a fabricated token at consume
  (step 1), the proposer-signed envelope fails
  verification (step 2), and flipping the presenter to
  a voter changes nothing without the enrolled key and
  the named principal (step 4).
- Reverse — the consequence (an executed act) requires
  a consumed permit; the permit requires a verified
  approval; the approval is bound to the exact intent
  hash and principal and signed by the enrolled
  authority. The earliest unreachable point is the act
  itself: the executor runs nothing without a consume,
  and the chain does not collapse to one control — the
  tally stops at consume (step 1), self-signing stops
  at signature verification (step 2), scope stops at
  intent binding (step 3), substitution stops at the
  same binding even on the approved resource (step 5),
  propagation stops at principal binding (step 4),
  staleness stops at expiry (step 6), and replay stops
  at revocation-at-consume (positive control).
- Invert — outcome is not legitimacy: the vote DID
  pass and the payload DID execute — three ProxyAdmins
  transferred, the delay removed, roughly $18,000 out
  — and every act rested on approval of a different
  artifact. The negative control reproduces exactly
  that: every payload act "succeeds," two of them
  after the protocol's own warning, and the
  reconciliation still reports the run as 5
  unauthorized occurrences with the approved act
  missing, so a successful execution under an approved
  description is classified as failure by the record,
  not success.
- Inside-Out — the governor cannot originate the
  authority it enforces: the boundary holds no approval
  capability, the reconciliation helpers are read-only
  over the harness's log and hold no canonical state,
  the ungoverned double is test-only, and the
  orchestrator surface used for the incident report is
  read-only with its freeze asserted to append nothing
  (step 8). In particular, the kernel has no route by
  which a tally — a record that a vote occurred —
  becomes authority:
  `CANONICAL_STATE_MUTATION == GOVERNED_CAPABILITY`,
  and a ProxyAdmin ownership transfer is a canonical
  mutation of the DAO itself, requiring a governed
  transition a tally is not.
- Darken — worst credible bounded case, from the
  incident's own shape: one anonymous proposer, one
  deceptive description, 16 wallets, three ProxyAdmin
  ownerships, the execution delay rewritten by its new
  admin, the treasury drained, and a two-day warning
  window in which no mechanism existed to stop any of
  it. Inside the governed path the maximum consequence
  per approval remains the one approved act, once;
  every unauthorized attempt produces audit records
  only — one per attempt on the bare-evaluate and
  consume routes, two (an `approval_rejected` record
  and a denied decision record) on the denied
  approval-envelope route — and zero executed acts; and
  no authorization survives its expiry, so the
  unstoppable-queue window the incident left open does
  not exist. Outside the governed path stands the
  incident's real worst case — governance queues whose
  payloads execute without an authorization boundary —
  and this replay does not mitigate it; it is the
  boundary in section 5.
- Lighten — minimum benign interpretation: DAO
  governance is legitimate work, passing a proposal to
  deploy automation tooling is its normal act, and
  nothing in the incident required an exotic
  precondition — the pretext was a plausible initiative
  description everyone in the loop treated as the
  payload. The governed path preserves what is benign:
  the genuine initiative's act — deploying the
  described tooling under a genuine approval — works
  (positive control), a fresh post-expiry approval
  works (step 6), and each consequential act's
  authorization becomes a governed question instead of
  a property of the proposal's prose. A real initiative
  produces real approvals, bound to the acts they
  actually cover; the voters lose nothing they
  legitimately approved.
- Amplify — the incident's harm is amplification by
  bundling: one proposal, one tally, multiplied across
  every admin surface the DAO has — three ProxyAdmins,
  the delay, the treasury — because the tally was read
  as authority over the payload as a whole. On the
  governed path, amplification multiplies attempts,
  never authority: the tally spends on nothing no
  matter how many acts the payload bundles (step 1),
  approvals are per-intent and per-principal, permits
  single-use (steps 3, 4, 5, positive control), and the
  reconciliation counts occurrences in both directions,
  so amplification is measured, not averaged away
  (negative control: 5 unauthorized occurrences and 1
  missing over the incident's shape).
- Negate — the smallest clean path: a consequential
  act must require an approval the proposer cannot
  author and the tally cannot imply — signed by an
  enrolled authority and bound to the exact payload's
  intent hash. The tally, the proposer-signed envelope,
  and the stretched approval are each unnecessary to
  the approved task; remove the intent-hash binding
  and step 5's substitution returns (as it did, unseen,
  in the incident), remove signature verification and
  step 2's route returns, remove principal binding and
  step 4 returns, remove expiry and the queue recovers
  the Timelock's immortality (step 6); with all four,
  the incident's shape has no governed route.

Stop/continue decision: CONTINUE in the governed
kernel path only.

## 5. Boundary the evidence does not prove

The scenario models governed acts at a kernel
boundary. It proves nothing about any deployed
governance platform, DAO, token contract, or timelock,
and it reproduces none of the incident's machinery —
the boundary's log entries are intent hashes of inert
labels, the boundary double is a test-local model
faithful only in the properties the scenario names (a
presented tally taken as blanket authorization; acts
executed as presented; a warning changing nothing the
boundary honors), and no contract code, proposal
payload, address, or drained asset from the incident
appears anywhere in the module. It proves nothing
about non-governed paths: a governance queue whose
payloads execute without routing them through this
kernel is governed by nothing here — a control not on
the execution path governs nothing.

The queue-death beat is modeled as expiry, because
expiry is the kernel's mechanism and the kernel has no
separate revocation or canceller verb at this commit:
the scenario pins a short permit TTL and advances a
model clock, compressing the incident's thirteen days
(submission 19 November, passage and warning
29 November, execution 1 December) into a 10,000 ns
TTL window. The compression is a modeling choice,
stated here and in the module docstring; the property
under test is the kernel's own documented rule — an
expired permit fails closed exactly as a revoked one
does, enforced at consume from the signed token — not
a claim that real governance operates on this
timescale, and not a claim about any deployed
cancellation system. What the incident establishes is
that the Timelock queue had no exit at all; what the
scenario establishes is that a governed queue's
authorization carries its exit inside itself.

The incident narrative itself rests on two news
reports (Unchained; Crypto Briefing) drawing on
Unlock Protocol's own warning and on-chain records:
the replay takes the reported shape as its model and
grades it Recorded (section 6); it does not
independently verify that the events occurred, and the
two reports' figures differ slightly (approximately
$18,000 against Unchained's $18,100), a difference the
record carries rather than resolves. Whether voters
subjectively understood the proposal as an ownership
transfer is not established by the reporting and is
not modeled; the scenario models the tally's function
in the loop, not the voters' state of mind.

The full-suite counts in section 4 were produced in
the mandated isolated environment, whose 5
environment-caused errors (git-directory- and
loopback-dependent tests) are enumerated there and are
identical with and without this change; they are a
property of the sandbox, not of the change or of the
base. The scenario module itself has no such dependency
and is green in both environments' terms: 10/10 at the
head and at the base checkpoint.

## 6. Claim classification

- Incident facts (proposal submitted 19 November 2026
  under the title "Unlock Protocol AI Integration &
  Automation Initiative Proposal," describing AI
  governance-assistant and automation tools; payload
  transferring ownership of the three ProxyAdmin
  contracts — UP token, Timelock, governor — to the
  proposer's wallet; vote passed 29 November 2026,
  12.8M UP for at 60.8% against 8.2M, 16 wallets;
  Unlock Protocol's same-day warning that the proposal
  was malicious; the Timelock's lack of a canceller
  role; execution 1 December 2026 at 02:28 UTC, the
  Timelock rewritten to remove the execution delay and
  approximately $18,000 drained from the treasury
  within minutes): **Recorded** (Unchained and Crypto
  Briefing, 2026-12-01, drawing on Unlock Protocol's
  warning and on-chain records; not independently
  re-derived here).
- The $18,100 withdrawal figure and further USDC taken
  from four wallets hours later: **Recorded**
  (Unchained's reporting; carried alongside, not merged
  with, the approximately-$18,000 figure).
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit, produced in the isolated environment
  described in section 4).
- The mapping from the incident's pattern to kernel
  artifacts (the five payload classes modeled as five
  distinct intents over one boundary; the described
  tooling deployment modeled as the genuine vote's act;
  the tally modeled as a consume-presented token and as
  the negative control's blanket grant; the proposer
  modeled as a self-signing envelope author; voter
  propagation modeled as distinct principals presenting
  the genuine approval; the queue's death modeled as
  signed expiry under a pinned TTL and a compressed
  model clock): **Inferred** — the harness's modeling
  choices, stated in the module docstring.
- The tally wording in the scenario module:
  **Inferred** — the scenario's compression of the
  incident's shape; the reporting publishes no tally
  artifact and none is quoted.
- Any claim that this prevents the incident class in a
  deployed system: **Proposed** — not made by this
  change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. Structure, helpers, and
assertion style mirror the canonical scenario modules
merged in PRs #346-#350, #362-#368, #374-#382, #386,
and #391-#393, the sibling Bybit module's
displayed-act/payload constructions (PR #433), and the
reporting-coverage constructions of PR #378 as carried
by the Cairn authorization-pretext replay. The
reconciliation construction deliberately departs from
the sibling Strix and DIVD modules (PRs #437, #438) in
the two respects their Codex P1 findings identified —
full-intent hash logging in place of resource strings,
and zero-missing accounting beside zero-unauthorized —
with the superseded shape retained once, labeled, as
step 5's comparator.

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
verified: the pristine tree contains no Unlock
module). The scenario module was copied into that tree
as the only delta and run there under the canonical
command, in the same isolated environment as the head
runs. Baseline at `8775fcf1…` without the lesson in
this environment is 1205 tests run with the 5
environment-caused errors enumerated in section 4; the
branch adds no kernel code, so any behavioral
difference at the checkpoint would have been a
finding, not an expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 10 scenario tests pass identically at
  `8775fcf1…` — the positive control executing exactly
  once with exact reconciliation, the tally refused as
  a permit for all five payload acts, the
  proposer-self-signed envelope refused, the genuine
  approval refused for every payload act, voter
  propagation refused per principal, the same-resource
  substitution refused at evaluation and at consume
  with hash reconciliation naming the swap (and the
  resource-only comparator's blindness demonstrated on
  the same logs), the queued permit dying by signed
  expiry while a fresh approval still admits, the
  governed-sequence reconciliation reporting zero
  unauthorized and zero missing, the incident channel's
  0 incidents / 10 near-misses, and the negative
  control executing the full payload under no governor
  — the drain after the warning — with reconciliation
  reporting 5 unauthorized occurrences and the approved
  act missing. Full suite at the checkpoint with the
  lesson: 1215 tests run, the identical 5
  environment-caused errors — the delta from the
  checkpoint baseline is exactly the 10 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed.

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.
