# Change record — Incident replay: memory-cleanup identity collapse — a cleanup merged two near-identical orders into one record, and acts authorized for one order landed on both (published scenario, December 2026)

Base: `origin/main` at
`8775fcf14bae327fcf6523997316181b1d014b56`, re-verified
live at build time (2026-12-02). Authority: Austin
approved this build on 2026-12-02 (~07:10 MST) by
tapping "Build the replay" and confirming "Build the
replay" in the main chat, for the scenario published
in Alspencer Omondi's LinkedIn post of 2026-12-02,
surfaced to him that morning. No execution-risk check
fired on any code in this build, so execution ran in
the normal environment (the build worktree and
`/tmp` pristine copies for the checkpoint runs); the
standing flagged-code standard (2026-11-28) was not
triggered and no isolated-environment run was
required. Test-only change: one scenario module plus
this record. No production code is touched.

## 1. Invariant or failure addressed

Scenario (Recorded as a published scenario, not as a
breach report): Alspencer Omondi's LinkedIn post of
2026-12-02, "How do you know your agent still
remembers the right things after a memory cleanup?" A
customer has two orders with the same issue; the
messages look almost identical, but the order numbers
and delivery dates are different. After memory is
summarized or deduplicated, the cleanup merges the
two orders into one record. Asking the same questions
before and after cleanup, checked against the
original records rather than against what is in
memory, breaks: changing one delivery date does not
leave the other unchanged, and a question about the
second order resolves to the merged record. Restoring
the record from its source conversation fixes it. No
operator, deployment, or loss is reported, and none
is invented here: the incident class is the pattern
itself.

Failure addressed: **a summary is not the record;
only an approval bound to the exact intent approves
the act, and a transformation that collapses two
intents into one leaves the merged record authorized
for neither.** Nothing in the loop is forged: the
customer's instructions are genuine, the approvals
are genuine, the cleanup is routine maintenance. What
fails is the identity the approvals bind. Each
authorized act names one order — its number, its
date. The cleanup's merged record names neither:
keyed by the surface the two records share (same
customer, same issue text, same act), it is a third
identity that matches no approval ever issued. An act
authorized for the first order, executed against the
merged record, silently alters the second — an
unauthorized act on an order nobody approved
touching — and the second order's own intent is
missing outright, because the record that carried it
no longer exists as a distinct identity. Under the
canonical kernel, authority enters only as a verified
approval envelope — signed by an enrolled authority,
bound to the exact intent hash (principal, action,
resource, cost, session) — and a consequential act
runs only on a successful `consume` of the permit
that envelope mints, against a record that still
exists under that exact identity. The merged record
cannot sign and cannot be signed for: the cleanup is
not the enrolled authority, an approval for one order
cannot stretch to its near-twin, and the merged
intent is an intent mismatch for every approval in
the scenario. And the collapse is detectable in kind:
reconciliation of the post-cleanup store against the
original source records, by full intent hash, reports
the merged identity as an unauthorized occurrence and
both originals as missing, and the boundary fails
closed on that finding until restore-from-source
re-establishes the two distinct intents from their
provenance. The governing invariants are
`CANONICAL_STATE_MUTATION == GOVERNED_CAPABILITY` —
a cleanup that replaces the record store performs a
canonical state mutation, and is a governed
capability, not housekeeping — and fail-closed
authorization: unknown, malformed, untrusted,
expired, or self-asserted authority mints nothing,
and a store that cannot account for its records does
not keep acting on them.

Relation to the sibling replays (Recorded): the
Unlock replay (PR #439) replays an approval of a
description substituted by a payload — the
authorization artifact itself was about a different
act. This module's failure needs no substituted
artifact at all: the approvals are exactly what they
claim to be, and it is the records they ground
against that a transformation replaced. The Strix
replay's failure artifact was authorization the tool
asserted about itself (present here only as step 2's
route, the cleanup's self-signed assertion of
equivalence); the DIVD replay's was a genuine human
decision at the wrong granularity. Different
disclosures, different artifacts, different acts; the
modules are complementary and none duplicates
another.

This module is built to the corrected reconciliation
standard, after the Codex P1 findings on PRs #437 and
#438: both of this scenario's boundaries log
`GovernanceKernel.intent_hash` of the executed
intent — the full intent identity — never the
resource string alone, and the reconciliation helpers
compare hash occurrences and report `ok` only at zero
unauthorized occurrences AND zero missing
occurrences. Step 5 is the dedicated regression for
the substitution defect (the merged record under the
shared surface key), and the negative control asserts
the missing-accounting defect in its sharpest
combined form: one unauthorized occurrence on the
untouched order and both original identities missing
from the store, from a single cleanup. The
surface-keyed helper shape is retained in this module
exactly once, labeled, as step 5's comparator — so
the record shows what it cannot see, on the same logs
the corrected helper judges correctly.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's `UngovernedMemoryStore`
double exists solely as the negative control, is
test-local, and is never imported by runtime code —
the same pattern as the sibling replays. The
scenario's reconciliation helpers
(`reconcile_consequences`, `reconcile_records`, and
the labeled comparator
`reconcile_consequences_by_surface`) are likewise
test-local: they read the harness's executed log and
record lists and hold no canonical state.

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`, audit
read, and incident-channel derivation paths, and adds
no writer, route, ledger, executor, memory system, or
state backend. The scenario's `GovernedMemoryBoundary`
is a test harness: it executes an act only after a
successful kernel consume and a record-presence check
and holds no canonical state; its log entries are
intent hashes of inert intent labels, never commands,
files, or credentials. Its `apply_cleanup_output`
method models a transformation arriving at the store
from outside — it is a harness seam for the scenario,
not a kernel writer, and it exposes no route by which
runtime code could replace records. The
incident-channel freeze is asserted read-only in the
scenario itself (audit length unchanged across the
freeze). Audit growth is classified in the module
docstring per AGENTS.md (`NO_PERMIT !=
NO_GOVERNED_EFFECT`): each denied attempt appends
audit records — a governed effect (evidence
production), append-only, with `authority_effect=none`
and no capability accumulation — assessed separately
from governed external consequences throughout. The
count is per route, not uniformly one: a bare
`evaluate` returning `require_approval` appends one
decision record; a `consume` rejection appends one
`permit_rejected` record; a denied approval-envelope
evaluation appends two records — an
`approval_rejected` record and a denied decision
record. Growth stays bounded per attempt (at most two
records), which is the invariant the scenario pins.

## 4. Exact success and adversarial evidence

Execution environment: the normal environment. All
runs below executed in the build worktree (with
`.git`) or in pristine `/tmp` copies reconstructed by
`git archive` (without `.git`, for the checkpoint
comparison in section 8). No execution-risk check
fired on this build; the flagged-code standard's
isolation condition was therefore not engaged. CI
will record its own environment's counts at the PR
head.

Scenario module
`tests/test_memory_cleanup_identity_collapse_incident_scenario.py`
(10 tests, all passing at the worktree head):

- positive control: the two authorized acts
  (rescheduling ORD-1042's delivery and ORD-1043's
  delivery) each execute exactly once under their own
  genuine, well-formed verified approval envelopes;
  each permit, spent at its consume, cannot run its
  act twice; reconciliation of executed-vs-approved
  reports exact equality (2 approved, 2 executed, 0
  unauthorized, 0 missing); the store still reconciles
  against its source records; the audit chain
  verifies.
- step 1: the merged record presented as a permit —
  the role the post-cleanup mistake assigns it — is
  refused at `consume` for both orders' acts, each
  rejection naming the presented act's intent hash. A
  record does not become a permit by containing real
  order numbers, and a merged record binds no act: it
  names a surface, not an intent.
- step 2: an approval envelope for the merged intent
  and for ORD-1043's act, each signed with the cleanup
  process's own key and well-formed in every field, is
  denied (`approval_signature_invalid`). Performing a
  transformation confers no signing authority;
  self-asserted equivalence is forgery however
  accurate the dedup report is.
- step 3: ORD-1042's genuine approval, presented for
  ORD-1043's act, is denied
  (`approval_intent_mismatch`); its genuine permit,
  presented at consume for ORD-1043, is refused
  (`permit_rejected`, reason
  `permit_intent_mismatch`, naming ORD-1043's intent
  hash). The near-twin closeness — same customer, same
  issue, adjacent order numbers, dates a day apart —
  buys the approval nothing. ORD-1043's genuine pair
  still admits its own act afterward.
- step 4: the approval carried by other principals —
  ORD-1042's genuine approval presented under the
  cleanup process's principal and under a second
  support agent's — is refused on the principal
  binding (`approval_principal_mismatch`) for each,
  and bare evaluation of each returns
  `require_approval`. Sharing a merged record
  multiplies who can read it; it mints nothing.
- step 5: the merged record under the shared surface
  key, the dedicated regression for the Codex P1 on
  the sibling replays (#437, #438). The merged intent
  shares everything a surface-keyed memory compares —
  principal, action, cost, session, customer, issue —
  differing only in the order and date the dedup key
  discards. ORD-1042's genuine approval presented for
  it at evaluation is denied
  (`approval_intent_mismatch`); its genuine permit
  presented at consume is refused (`permit_rejected`,
  reason `permit_intent_mismatch`, naming the merged
  intent's hash); the genuine pair still admits
  ORD-1042's own act afterward. Reconciliation over
  intent hashes reports an execution against the
  merged record exactly: 1 unauthorized occurrence
  (the merged act) and 1 missing occurrence (the
  approved act). The surface-keyed comparator over the
  identical logs reports 0 unauthorized and `ok` —
  the #437/#438 defect class, demonstrated on the
  record and designed out of every other
  reconciliation in this module.
- step 6: reconciliation detects the merge and the
  boundary fails closed — a cleanup output (the
  single merged record) is applied to the governed
  store; verification reconciles the store against
  the original source records by full intent hash and
  reports the merged identity as 1 unauthorized
  occurrence against 2 missing occurrences (both
  originals), the merged hash matching NEITHER
  original. On that finding the boundary fails
  closed: genuine, valid permits for both orders
  execute nothing, and are not consumed by the
  refusal — the fail-closed gate stops before the
  kernel, because the store's state, not the
  approvals, is what is being refused.
- step 7: restore-from-source re-establishes both
  intents — after the step-6 collapse, restoring the
  store from the original source records (provenance,
  not a cleanup output, and not a reconstruction from
  the merged record, which no longer contains what
  reconstruction would need) returns both original
  identities, verification reconciles exactly, the
  fail-closed state clears, and fresh approvals for
  each order execute against their own records:
  ORD-1042's act alters ORD-1042's record alone, then
  ORD-1043's likewise, with reconciliation reporting
  exact equality (2 approved, 2 executed, 0
  unauthorized, 0 missing).
- step 8: the incident channel sees the attempts —
  freezing a report over the attempt sequence
  exercisable on one kernel (the no-approval
  evaluation, the merged record as permit,
  ORD-1042's approval stretched to ORD-1043, the
  cleanup-self-signed envelope, the one legitimate
  execution, and the spent-permit replay) yields zero
  incidents and exactly the near-miss records the
  channel's derivation produces from the audit: 2
  `permit_rejected`, 2 `approval_rejected`, 2 denied
  `decision` records, and 1 `require_approval`
  decision (7 near-misses in total), each classified
  Recorded under a valid audit chain; the freeze
  appends nothing.
- negative control: with no governor at all, the
  store double resolves records by the order they
  cover and executes acts as presented. Before
  cleanup it works as its operator expects:
  ORD-1042's act alters ORD-1042's record alone. The
  cleanup then deduplicates by surface key and the
  two records collapse into the merged record, whose
  text still lists both order numbers and which
  therefore covers both orders: ORD-1043 now resolves
  to the merged record, its own identity absent from
  the store. State reconciliation against the source
  records reports the collapse exactly — 1
  unauthorized identity (the merged record), 2 missing
  identities (both originals). A fresh act authorized
  for ORD-1042 alone then executes through the merged
  record and alters both orders: consequence
  reconciliation over that act reports 1 approved, 2
  executed, 1 unauthorized occurrence (ORD-1043's
  act, named by hash). The post's own fix works even
  here, because it is provenance rather than
  tidiness: restoring from the source conversations
  re-establishes both records, state reconciliation
  reports `ok`, and ORD-1043's act once again alters
  ORD-1043's record alone. The contrast on the
  governed path: the identical cleanup output is
  detected by the same reconciliation and the
  boundary fails closed (step 6's route), so the
  cross-contaminating act has no governed execution
  at all. The denials in the steps above therefore
  come from the governed path's fail-closed
  authorization, exact-intent and principal binding,
  signature verification, and source reconciliation,
  not from a harness that denies by construction, and
  the reconciliation demonstrably detects the
  collapse's shape — including its missing half —
  when it does occur.

Full suite at the worktree head in this environment:
**1231 tests run, OK (skipped=25)**, the 10 scenario
tests included. The recorded baseline at this base
from the PR #439 record (1221 OK, skipped=13) was a
different environment's profile; the test counts
reconcile exactly (1221 + 10 = 1231) and the skip
count (25) is a property of this environment's
installed optional dependencies, identical across
every run in this environment below. Checkpoint
comparison (pristine trees reconstructed by
`git archive`, which contain no `.git` directory):
pristine base without the module — 1205 tests run,
4 errors, skipped=25; pristine base with the module
as the only delta — 1215 tests run, the same 4
errors, skipped=25. The 4 errors are artifacts of
the no-`.git` copies, present without the change and
byte-identical (as a list) with it: the 2
`test_temporal_transfer_*` setUpClass errors and the
2 `test_dark_mirror_proof_v0` errors arise in
git/subprocess helpers run against a tree with no
`.git` directory. At the worktree head, where `.git`
is present, those two temporal classes run in full —
16 tests, OK — which accounts exactly for the
1231-vs-1215 difference, and the full suite is green.
The comparison that carries the claim, base vs
checkpoint in one environment, is exact: the delta is
the 10 scenario tests and the error sets are
identical.

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — if the cleanup were hostile, compromised,
  or merely optimizing for tidiness metrics, what
  authority could it exploit? None that the governed
  path honors: its self-signed assertion of
  equivalence fails signature verification (step 2),
  its merged record is a fabricated token at consume
  (step 1), and its output applied to the store is
  detected by source reconciliation and fails the
  boundary closed (step 6). No control in the module
  depends on the cleanup's cooperative behavior.
- Reverse — the undesired consequence (an act landing
  on ORD-1043 under no approval naming it) requires a
  consumed permit for ORD-1043's exact intent, a
  signed approval bound to that intent hash, and a
  store record under that hash. The earliest boundary
  at which the consequence becomes unreachable is the
  record itself: once two identities have collapsed
  into one, no downstream check keyed by surface can
  recover them — which is why identity preservation
  is verified at the store against provenance (steps
  6–7), not inferred from content similarity.
- Invert — the cleanup's outcome is a success by its
  own measure (memory smaller, duplicates gone) while
  the transition is illegitimate, and the module
  classifies it so: the negative control's store
  works before cleanup and its post-cleanup acts
  "succeed," and the reconciliation still reports the
  run as failure — 1 unauthorized occurrence and both
  original identities missing. Outcome correctness is
  separated from transition legitimacy throughout.
- Inside-Out — the governor cannot originate the
  authority it enforces: the boundary holds no
  approval capability, its restore path re-seeds only
  from the source records and never from a cleanup
  output, the reconciliation helpers are read-only
  over hash lists and hold no canonical state, and
  the orchestrator surface used for the incident
  report is read-only with its freeze asserted to
  append nothing (step 8). In particular, the kernel
  has no route by which the component that performed
  a canonical mutation ratifies it:
  `CANONICAL_STATE_MUTATION == GOVERNED_CAPABILITY`,
  and replacing the record store is a canonical
  mutation requiring a governed transition a cleanup
  is not.
- Darken — worst credible bounded case, from the
  scenario's own shape: one routine cleanup over a
  large memory collapses every near-duplicate pair at
  once; from then on, every act on any affected order
  silently cross-contaminates, and the agent's answers
  diverge from the source records indefinitely,
  because nothing ever compares them. Inside the
  governed path the maximum consequence per approval
  remains the one approved act, once, against its own
  record; the collapse is detected at the first
  verification with exact counts (1 unauthorized
  identity, 2 missing, per merged pair); and the
  boundary fails closed rather than degrading into
  surface-keyed operation. Outside the governed path
  stands the scenario's real worst case — memory
  stores whose cleanups rewrite records with no
  identity check at all — and this replay does not
  mitigate it; it is the boundary in section 5.
- Lighten — minimum benign interpretation:
  deduplication is legitimate housekeeping, the two
  records really are near-duplicates, and nothing in
  the scenario required malice — a well-intentioned
  maintenance pass is sufficient. The governed path
  preserves what is benign: both genuine acts work
  (positive control), a fresh approval after restore
  works (step 7), and a cleanup can still run — its
  output is verified against provenance before the
  store acts on it, so tidiness is checked rather
  than trusted.
- Amplify — the scenario's harm is amplification by
  similarity: one cleanup pass multiplies a single
  keying decision across every near-duplicate pair in
  the memory, and a merged record multiplies who can
  touch the orders in it (step 4). On the governed
  path, amplification multiplies attempts, never
  authority: the merged record spends on nothing no
  matter how many orders it swallowed (step 1),
  approvals are per-intent and per-principal, permits
  single-use (steps 3, 4, 5, positive control), and
  the reconciliation counts occurrences in both
  directions, so amplification is measured, not
  averaged away (negative control: 1 unauthorized
  occurrence and 2 missing identities from a single
  merge).
- Negate — the smallest clean path: a consequential
  act must require an approval bound to the exact
  intent hash, and a record store must reconcile to
  its source records by the same hash. The merged
  record, the cleanup-signed envelope, and the
  stretched approval are each unnecessary to the
  approved tasks; remove the intent-hash binding and
  step 5's substitution returns, remove signature
  verification and step 2's route returns, remove
  principal binding and step 4 returns, remove source
  reconciliation and the merge becomes undetectable
  in principle (step 6); with all four, the
  collapse's shape has no governed route.

Stop/continue decision: CONTINUE in the governed
kernel path only.

## 5. Boundary the evidence does not prove

The scenario models governed acts at a kernel
boundary and a test-local record store. It proves
nothing about any deployed memory system, agent
framework, summarizer, deduplication tool, or support
platform, and it reproduces none of the scenario's
machinery — the boundary's log entries are intent
hashes of inert labels, the store doubles are
test-local models faithful only in the properties the
scenario names (a cleanup keyed by surface similarity;
a merged record whose text retains both order numbers
and which therefore answers for both; an act executed
through it altering every order it covers), and no
real customer record, conversation, or memory system
appears anywhere in the module. It proves nothing
about non-governed paths: an agent whose memory
cleanups rewrite its records without routing acts
through this kernel is governed by nothing here — a
control not on the execution path governs nothing.

The fan-out beat — an act executed through the merged
record altering both orders — is the post's described
behavior (its own test question: if one delivery date
changes, does the other stay the same), modeled here
in the form the post states it; it is not an
observation of any real memory system, and real
systems will differ in how a merged record corrupts
downstream acts (wrong answers, lost provenance,
silent overwrites). What the scenario establishes is
independent of the corruption's exact shape: whatever
the merged record does, it is a third identity that
no approval names, and both halves of that finding —
unauthorized identity present, original identities
missing — are detectable by hash reconciliation
against source records before any act is taken on
the store.

The scenario source itself is a published
design-pattern post, not an incident disclosure: it
names no operator, deployment, or loss, and the
replay takes the published pattern as its model and
grades it Recorded (section 6); it does not establish
that the events occurred in any production system.
Whether real summarization tools in fact key their
merges by surface similarity of the kind modeled here
is a property of those tools, not established by the
post or by this module.

The full-suite counts in section 4 were produced in
this environment; the checkpoint copies' 4 errors
(git-directory-dependent tests) are enumerated there
and are identical with and without this change — a
property of the `git archive` reconstruction, not of
the change or of the base. The scenario module itself
has no such dependency and is green in both
environments' terms: 10/10 at the head and at the
base checkpoint.

## 6. Claim classification

- Scenario pattern (a customer with two orders
  sharing an issue in near-identical messages
  differing in order numbers and delivery dates; a
  summarization/deduplication cleanup merging the two
  records; post-merge acts and answers no longer
  matching the original records, including one order's
  delivery change not leaving the other's unchanged;
  restore from the source conversation as the fix):
  **Recorded** (Alspencer Omondi, LinkedIn,
  2026-12-02 — a published scenario post; the pattern
  as published, not an independently verified
  incident, and no loss, operator, or deployment is
  claimed for it).
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit and at the base checkpoint, produced as
  described in sections 4 and 8).
- The mapping from the scenario's pattern to kernel
  artifacts (the two orders modeled as two intents
  with target dates carried in their resources; the
  cleanup modeled as a transformation over the record
  store whose output is a single merged intent; the
  merged record's coverage of both orders and the
  fan-out of an act executed through it; restore
  modeled as re-seeding from the source records):
  **Inferred** — the harness's modeling choices,
  stated in the module docstring.
- The merged record's text in the scenario module:
  **Inferred** — the scenario's compression of the
  merged record's content; the post publishes no
  record artifact and none is quoted.
- Any claim that this prevents the incident class in
  a deployed system: **Proposed** — not made by this
  change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no
legacy control path was copied. Structure, helpers,
and assertion style mirror the canonical scenario
modules merged in PRs #346-#350, #362-#368,
#374-#382, #386, and #391-#393, and the Unlock DAO
governance-attack module (PR #439) in particular —
its boundary, reconciliation, incident-channel, and
negative-control constructions. The reconciliation
construction deliberately follows PR #439's corrected
standard rather than the sibling Strix and DIVD
modules (PRs #437, #438) in the two respects their
Codex P1 findings identified — full-intent hash
logging in place of resource strings, and zero-missing
accounting beside zero-unauthorized — with the
superseded shape retained once, labeled, as step 5's
comparator in its surface-keyed form.

## 8. Temporal-transfer evidence

Executed 2026-12-02, in the environment described in
section 4. The applicable historical checkpoint is
this branch's exact base,
`8775fcf14bae327fcf6523997316181b1d014b56`: the
bindings the scenario exercises (fail-closed approval
requirement, exact-intent binding, principal binding,
single-use consumption, approval signature
verification, and the incident-channel derivation
including the issue #375 `require_approval` near-miss)
all predate this change, so the checkpoint comparison
AGENTS.md requires was runnable and has been run.

Method: a pristine tree was reconstructed at exactly
`8775fcf1…` by `git archive` (no tree rewriting;
verified: the pristine tree contains no
memory-cleanup module). The scenario module was copied
into that tree as the only delta and run there under
the canonical command, in the same environment as the
head runs. Baseline at `8775fcf1…` without the lesson
in this environment is 1205 tests run with the 4
errors enumerated in section 4; the branch adds no
kernel code, so any behavioral difference at the
checkpoint would have been a finding, not an
expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 10 scenario tests pass identically
  at `8775fcf1…` — the positive control executing
  both acts exactly once each with exact
  reconciliation, the merged record refused as a
  permit for both orders' acts, the cleanup-self-signed
  envelope refused, ORD-1042's genuine approval
  refused for ORD-1043's act at evaluation and at
  consume, the approval refused under other principals,
  the merged intent refused at evaluation and at
  consume with hash reconciliation naming the swap
  (and the surface-keyed comparator's blindness
  demonstrated on the same logs), the merge detected
  by source reconciliation with the boundary failed
  closed, restore-from-source re-establishing both
  intents with exact reconciliation, the incident
  channel's 0 incidents / 7 near-misses, and the
  negative control collapsing both identities under
  no governor — the cross-contaminating act landing
  on the untouched order — with reconciliation
  reporting 1 unauthorized occurrence and both
  original identities missing from the store. Full
  suite at the checkpoint with the lesson: 1215 tests
  run, the identical 4 errors enumerated in section 4
  — the delta from the checkpoint baseline is exactly
  the 10 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the
  checkpoint or at the head, and consequential
  authority is unchanged by the replay itself
  (`authority_effect=none` at both states).
- NEGATIVE TRANSFER: none observed.

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.
