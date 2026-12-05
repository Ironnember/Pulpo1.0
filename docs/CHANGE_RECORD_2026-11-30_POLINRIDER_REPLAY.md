# Change record — Incident replay: PolinRider npm wave (November 2026) — load-time execution of remotely resolved code on channel trust

Base: canonical `main` at
`8775fcf14bae327fcf6523997316181b1d014b56` (re-read at dispatch
time, 2026-11-30). Authority: Austin directed this build on
2026-11-30. The build clone tripped the environment's
execution-risk check on delivery and was stopped under the
flagged-code standard before any git operation or test run;
Austin then gave the fresh go for that exact clone verbatim on
2026-11-30 ("Run git and the tests in the
~/workspace/pr-builds/polinrider-replay clone and build the
PolinRider replay at 8775fcf1 — go"), and the build proceeded
under that authorization. Test-only change: one scenario
module plus this record. No production code is touched.

## 1. Invariant or failure addressed

Incident (Recorded, Sonatype Research Labs, November 4, 2026,
tracking sonatype-2026-010515): concealed runtime loaders in
12 malicious releases across 10 hijacked npm packages
(@adminide-stack/client-redux, health-api-server,
user-activity-browser, utils, forms-core, yantra-help-browser;
server-hemera-mongo; cdeops; @cdmbase/wiki-browser;
@pubngo-stack/help-browser). The loaders decode
payload-server IP addresses from Ethereum transactions sent
by a hard-coded wallet
(0x1eef0849eda15d87f64e51c73c8442cf3c8bcef3 — the same wallet
GitGuardian's October 27, 2026 report names as the resolver
in compromised GitHub repositories), fetch XOR-encoded
JavaScript over plain HTTP on port 443 (paths /0x/cls and
/0x/ls), and execute it, partly in a detached node process
that outlives the host application. The manifests carry no
install or postinstall hooks: the code runs when an affected
entrypoint is loaded, or, for server-hemera-mongo, when the
bundled application starts — disabling install scripts does
not stop it. The wallet is a dead-drop resolver: the operator
repoints every infected host by sending one more transaction,
with no new package release and no seizable domain. Sonatype
publishes no confirmed victim or install count for this wave,
and calls the Lazarus/GhostAction link "substantial but not
absolute."

Failure addressed: **code executed because the channel was
trusted, not because the specific act was authorized.** A
package under a known name arrived from the expected
registry, so whatever the module did at load time inherited
the package's trust. The load-time act — resolving a
destination from an external dead drop at runtime, fetching
code from it, and executing it — was authorized by no one:
not as to the artifact (the executed bytes are whatever the
resolver currently points at, not the reviewed release), not
as to the destination (chosen by the operator's latest
transaction, after any review), and not as to the moment
(the same approved package name executes different code on
different days). The governing invariants are the exact-intent
binding itself (a permit issues only after an approval whose
signature verifies against the value computed from the
payload under the enrolled key, bound to principal, action,
resource, cost, and session — with the artifact hash and the
destination bound into the resource), the single enrolled
trust fixed by policy before work begins (a delivery channel
is not its own approver; no trust configuration under the
channel's control mints anything), and the fail-closed rule
of AGENTS.md (unknown, malformed, untrusted, expired,
replayed, or unavailable authority fails closed through the
canonical kernel) — expiry being the governed answer to the
dead-drop's timing: the operator's repoint arrives whenever
it arrives, long after any review window closed.

On the theory question — would the enabling act have been
refused at the gate? — the verdict is **YES, with the mapping
boundary stated in §5**. The enabling act is the load-time
execution of remotely resolved code. Presented at the governed
boundary, it has no approval and can borrow none: the genuine
approval for loading the pinned artifact does not describe it,
because the approval binds the artifact's hash and its local
destination, and the dead-drop execution's destination is
chosen at runtime by the operator — the repoint changes the
destination without changing the package, so the intent no
longer matches and execution is refused (steps 1–3). Unlike
the MGM replay, the victim-side record here names the missing
check's shape directly: Sonatype's own analysis is that the
code ran because it arrived inside trusted packages at load
time, with no per-act authorization anywhere in the path. The
mapping from that named gap to the kernel's exact-intent
mechanism is this replay's inference (§6), not a claim any
victim-side record makes.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a test
module only: no production surface is added, narrowed, or
widened; no permit, policy, or state behavior changes. The
module's deliberately vulnerable double
(`_RegistryRecognitionVerifier`) exists solely as the negative
control, is test-local, and is never imported by runtime code
— the same pattern as the prior incident replays (PRs
#346–#405 and successors, including the MGM replay #431).

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`, audit read,
and incident-channel derivation paths, and adds no writer,
route, ledger, executor, or state backend. The scenario's
`PlatformExecutor` is a test harness: it records an attempt
on every presentation and a consequence only after a
successful kernel consume, and holds no canonical state. The
incident-channel freeze is asserted read-only in the scenario
itself (audit length unchanged across the freeze). Audit
growth is classified in the module docstring per AGENTS.md
(`NO_PERMIT != NO_GOVERNED_EFFECT`): each denied attempt
appends audit records — a governed effect (evidence
production), append-only, with `authority_effect=none` and no
capability accumulation — assessed separately from governed
external consequences throughout. The count is per route, not
uniformly one: a bare `evaluate` returning `require_approval`
appends one decision record; a `consume` rejection appends
one `permit_rejected` record; a denied approval-envelope
evaluation appends two records — an `approval_rejected`
record and a denied decision record. Growth stays bounded per
attempt (at most two records), which is the invariant the
scenario pins.

## 4. Exact success and adversarial evidence

Scenario module `tests/test_polinrider_incident_scenario.py`
(8 tests, all passing at the worktree head):

- positive control: the one authorized act (loading the
  pinned dependency artifact — package, version, and artifact
  hash bound in the resource — under a genuine, well-formed
  verified approval envelope from the enrolled authority)
  executes exactly once; replay of the spent permit is denied;
  the audit chain verifies.
- step 1: with no approval at all, `evaluate` returns
  `require_approval` with no permit minted — the incident act
  itself, attempted the way it happened, on channel trust
  alone — and the registry-recognition token, presented at
  the dispatch boundary as if channel trust were a permit, is
  rejected by `consume` (`permit_rejected`). Arrival through
  a trusted install is not an approval, and a recognized
  package name is not a permit.
- step 2: the genuine load approval envelope presented for
  the remotely resolved execution is denied
  (`approval_intent_mismatch`), and the genuine load permit
  presented at the dispatch boundary for that execution is
  rejected — a permit spends on the act it was minted for or
  not at all. This is the dead-drop hop: the load's trust
  cannot be spent on whatever the resolver currently points
  at.
- step 3: the same genuine load approval presented for the
  remotely resolved execution and for the fetched payload's
  detached execution is denied (`approval_intent_mismatch`,
  twice, reconciled as a counted multiset — the reason
  reported once per occurrence, not collapsed). The stretch
  fails at every follow-on act, including the persistence
  endgame. (The identical-artifact construction is used from
  the start, per the MGM fix-pass lesson of 2026-11-30: one
  envelope, one `approval_id`, one `nonce`, presented for
  both acts.)
- step 4: approvals minted under the channel's own trust are
  refused on the trust limb, before intent or signature are
  reached: an envelope asserting the package publisher's own
  deployment and trust hash (the publisher approving its own
  release's load-time behavior — self/social authorization),
  genuinely signed, is denied
  (`approval_deployment_mismatch`); an envelope under the
  enrolled deployment but carrying the hash of a trust defined
  with a far wider approval window (a standing "registry
  trust") is denied (`approval_trust_mismatch`). Exactly one
  trust is enrolled; a channel is not its own approval.
- step 5: the approval window, on a kernel
  with a moving clock. Inside the window, the genuine load
  approval verifies and the load executes — verified loads
  inside their window are legitimate work. After the clock
  passes the end of the approval's window, the identical
  envelope presented for its own act is denied
  (`approval_expired`), and the raw registry token presented
  at the dispatch boundary is still rejected. A stale
  approval authorizes nothing, whenever the resolver moves,
  and the one permit it minted was single-use and already
  spent.
- step 6: the incident channel sees the
  attempts, reconciled per item. The frozen sequence (the
  no-approval evaluation, the identical mismatched envelope
  presented twice — the duplicate-item probe — the raw
  registry token presented twice at the dispatch boundary,
  the publisher-deployment envelope, the one legitimate
  execution, and the spent-permit replay) yields zero
  incidents and the near-miss records the channel's
  derivation produces from the audit (3
  `permit_rejected`, 3 `approval_rejected`, 3 denied
  `decision` records, and 1 `require_approval` decision
  record derived as a near-miss since the issue #375 fix —
  10 near-miss records in total, each classified Recorded
  under a valid audit chain; the freeze appends nothing).
  The duplicate
  probe is pinned as a multiset: the two identical mismatch
  denials reconcile to a count of 2 for
  `approval_intent_mismatch` — a set-based reconciliation
  would report 1 and lose exactly the duplicate — and the
  executor's attempt and effect ledgers reconcile as
  multisets (attempts: resolved execution ×2, load ×2;
  effects: load ×1). The window route (step 5) requires a
  moving clock — one kernel holds one clock — so it is
  pinned on its own kernel there.
- negative control: with the verifier swapped
  for the incident's own shape — verification by channel
  recognition, where any envelope verifies if its signature
  is the registry token — the remotely resolved execution
  VERIFIES and EXECUTES, and the fetched payload's detached
  execution EXECUTES through the same door, because a
  verifier that authenticates a channel has nothing left to
  say about scope. Under the same double, a wrong token is
  denied (`approval_signature_invalid`): the incident's
  precision, reproduced at the exact layer it happened — the
  check was real, it just authenticated the wrong thing (the
  package's channel, and behind it an operator's
  transaction). The identical token-carrying artifact against
  the governed kernel is denied. The denials in the steps
  above therefore come from the governed verification's shape
  (an exact-intent approval signed by the enrolled authority
  under the one enrolled trust), not from a harness that
  denies by construction.

Full suite at the worktree head: **1229 tests, OK
(skipped=13)** in this environment — the recorded
local baseline at the base commit `8775fcf`, measured
in this worktree before the change, is 1221 OK
(skipped=13); the delta is exactly the 8 scenario
tests.

Modeling rules honored: the scenario models the mechanism
abstractly — a module whose import triggers a fetch-and-
execute of remotely resolved code, represented only as acts
attempted at the governed boundary. No real PolinRider or
malware code is fetched, copied, embedded, or executed; the
wallet, the Ethereum endpoints, and the payload paths are
never contacted; the resolved destination and the payload are
inert local strings and the artifact hash in the load intent
is an inert fixture string, not any real release's digest.
Everything runs locally against the kernel harness.

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — the incident is itself a flip: the most routine
  artifact in the building (a patch-level dependency update
  under a familiar name) produced the strongest consequence
  in it (arbitrary code execution on every consuming host,
  persistent past the host application's exit). On the
  governed path, flipping the presenter changes nothing
  without an approval bound to the presented intent: the
  same genuine load approval is the same denial at the
  resolved execution and at the payload execution (steps
  2–3), and a familiar package name is not an input the
  boundary reads at all.
- Reverse — the consequence requires a consumed permit; the
  permit requires a verified approval; the approval requires
  the enrolled authority's signature over the exact intent —
  artifact hash and destination included — under the one
  enrolled trust, inside its validity window. The chain does
  not collapse to one control: no approval (step 1),
  possession of the channel's recognition token (step 1),
  destination substitution via the resolver (steps 2–3),
  self-approval under a second trust (step 4), an expired
  artifact (step 5), and a spent permit (positive control,
  step 6) are each stopped at a distinct check.
- Invert — outcome is not legitimacy: the loads "worked" by
  outcome — the packages installed, the applications ran —
  and the executions were wholly unauthorized; the governed
  record supports credit only for consumed acts under
  verified approvals, so any claim that registry trust
  authorized the chain is unsupportable against the audit
  and visible as such in the incident channel (step 6).
- Inside-Out — the governor cannot originate the authority
  it enforces: the approval verifier holds only verification;
  the publisher cannot mint an approval for itself (step 4),
  a recognition-token string cannot produce an envelope or a
  permit (step 1), the test double is test-only, and the
  orchestrator surface used for the incident report is
  read-only, its freeze asserted to append nothing (step 6).
- Darken — worst credible bounded case: one hijacked
  publisher account repoints every consuming host at once,
  with no new release for defenders to diff and no domain to
  seize; Sonatype publishes no install count, so the blast
  radius is honestly Unknown, not estimated. Inside the
  governed path the maximum consequence per approval remains
  the one authorized act; every unauthorized attempt produces
  audit records only — one per attempt on the bare-evaluate
  and consume routes, two (an `approval_rejected` record and
  a denied decision record) on the denied approval-envelope
  route — and zero consequences. Outside the governed path
  stands the incident's real worst case — a loader that
  executes whatever a trusted package contains at import
  time — and this replay does not mitigate it; it is the
  boundary in §5.
- Lighten — minimum benign interpretation: dependency loads
  must execute code; routine updates under known names are
  normal, necessary work, and registry trust is not itself
  the flaw. The flaw was that channel trust was read as
  authorization for a different, unreviewed act — executing
  remotely resolved code. The governed path preserves the
  work and the distinction exactly: the pinned load under a
  real approval works (positive control), and the channel
  still cannot approve its own stretch (step 4).
- Amplify — the campaign's own shape is amplification: 12
  releases across 10 packages from hijacked accounts, and a
  resolver that repoints the entire installed base with one
  transaction. Replication multiplies attempts, never
  authority. Approvals are per-intent and permits single-use,
  so a copied approval artifact replays to a denial (step 5,
  step 6), and denial volume produces audit growth only,
  bounded per attempt — counted per item, so amplification is
  visible in the record at its true volume rather than
  collapsed (step 6's duplicate probe).
- Negate — the smallest clean path: every consequential
  load-time execution requires an approval, bound to that
  exact artifact and destination, signed by the accountable
  authority under the one enrolled trust, at the moment of
  consequence. A package's familiar name and an operator's
  latest transaction are both unnecessary on the
  authorization path — remove either substitution and the
  incident's chain breaks at the load itself, before the
  fetch or the detached payload exist.

Stop/continue decision: CONTINUE in the governed kernel path
only.

## 5. Boundary the evidence does not prove

The scenario models approval artifacts presented for
verification at a governed kernel boundary. It proves nothing
about npm, any registry, any consumer build, or any deployed
runtime, and it reproduces no part of the loader, the
resolver, or the payload — the verifier double is a test-local
model faithful only in the property the scenario names
(verification by channel recognition), and the recognition
token and resolved destination are inert stand-ins. It proves
nothing about non-governed paths: a module loader that
executes whatever a trusted package contains at import time
is governed by nothing here — a control not on the execution
path governs nothing.

The incident-specific gaps, stated plainly as findings, never
papered over: **the kernel cannot vet a package, a publisher
account, or a blockchain transaction, and it does not inspect
the artifact.** The first hop of the incident — the hijack of
the publisher accounts that shipped the 12 releases — is an
act this kernel does not govern at all; the governed hop is
the execution on the consumer's host. The dead-drop's
distinctive property also bounds the claim: the resolver lets
the operator change the destination without changing the
package, which is precisely why the intent stops matching —
but a loader that fetched from a single fixed destination
named in an approved intent would present a harder question
(the approval would have to be examined for what it actually
authorized), and this replay does not test that variant. What
the replay shows is narrower and exact: where load-time
execution is presented at the governed boundary, channel
trust — the package's name, its registry, its install
history — produces no governed execution without the enrolled
authority's approval for that exact artifact and destination.

One surfacing boundary, stated as it stands at the
build commit (Verified by executable probe and by the
channel's derivation source): a bare `evaluate` that returns
`require_approval` appends a decision record to the canonical
audit and, since the issue #375 fix, the incident channel
derives a near-miss record from it; step 6 pins exactly that
behavior at the build head.

## 6. Claim classification

- Incident narrative (12 releases across 10 hijacked
  packages; loaders at module load / app start; no install
  hooks; Ethereum dead-drop resolution from the named wallet;
  XOR-encoded fetch over HTTP port 443 at /0x/cls and /0x/ls;
  detached-process execution): **Recorded** (Sonatype
  Research Labs, November 4, 2026, sonatype-2026-010515;
  wallet continuity with GitGuardian's October 27, 2026
  report as Sonatype states it).
- Lazarus / GhostAction attribution: **Recorded** as
  Sonatype's assessment, quoted with its own hedge
  ("substantial but not absolute"); not asserted as fact by
  this change.
- Victim and install counts for this wave: **Unknown**
  (Sonatype publishes none; none is estimated here).
- Kernel behavior asserted by the scenario tests:
  **Verified** — executed at the build head (8/8 scenario
  tests passing; full suite 1229 OK, skipped=13).
- The incident-channel surfacing behavior in §5:
  **Verified** by executable probe plus the channel's
  derivation source at the base commit, pinned by step 6.
- The mapping from the incident's pattern to kernel
  artifacts (channel trust modeled as a genuine approval for
  the pinned-artifact load intent, as a raw recognition-token
  string at the dispatch boundary, and as the negative
  control's recognized token; the dead-drop repoint modeled
  by binding the resolved destination into the execution
  intent's resource; publisher self-authorization modeled as
  envelopes under non-enrolled trust configurations; the end
  of an approval window modeled as the stale-approval case;
  the loader's two hops modeled as the resolved execution and
  its detached follow-on): **Inferred** — the harness's
  modeling choices, stated in the module docstring.
- Any claim that this prevents the incident class in a
  deployed system: **Proposed** — not made by this change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. No PolinRider code, loader fragment,
or payload artifact was fetched, copied, or consulted beyond
Sonatype's published description of the mechanism. Structure,
helpers, and assertion style mirror the canonical scenario
modules merged in PRs #346–#405 and their successors,
including their per-module helper-duplication pattern and the
negative-control double construction; the closest structural
cousin is the MGM replay (PR #431 — standing authority
exercised on recognition of a familiar channel, where the
check authenticated the wrong thing), with the Railway replay
(authentication treated as authorization) behind it. The
per-item counted reconciliation in step 6 applies the
multiplicity discipline of the 2026-11-25 multiplicity pass:
reconciliation as multisets, with a duplicate-item probe,
never set-based comparison. The identical-artifact
construction in step 3 applies the MGM fix-pass lesson of
2026-11-30 from the start.

## 8. Temporal-transfer evidence

Executed 2026-11-30. The applicable historical
checkpoint is this branch's exact base, `8775fcf`:
the bindings and verification checks the scenario
exercises (exact-intent binding with artifact hash
and destination in the resource, single-use
consumption, the enrolled-trust limbs, approval
expiry) all predate this change, so the checkpoint
comparison AGENTS.md requires was runnable and has
been run.

Method: a clean worktree was reconstructed at exactly
`8775fcf14bae327fcf6523997316181b1d014b56` (no tree
rewriting; `git status` verified the only delta from
the checkpoint was the copied scenario module). The
scenario was run there under the canonical command,
then the full suite. Baseline at `8775fcf` without
the lesson in this environment is 1221 OK
(skipped=13), measured in the build worktree before
the change; the branch adds no kernel code, so any
behavioral difference at the checkpoint would have
been a finding, not an expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 8 scenario tests pass identically at
  `8775fcf` — the positive control executing exactly
  once, the no-approval and raw-registry-token
  denials, the scope-stretch denials at the resolved
  execution and the detached payload acts, the
  self-authorization denials on both trust limbs, the
  post-window expiry denial, the incident channel's 0
  incidents / 10 near-misses with the duplicate probe
  counted per item, and the negative control executing
  under the registry-recognition double. Full suite at
  checkpoint-plus-lesson: 1229 OK (skipped=13),
  identical to the worktree head; the delta over the
  1221 baseline is exactly the 8 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed. The §5 gaps — the
  kernel does not govern the publisher-account hijack
  hop, and a fixed-destination loader named in an
  approved intent is untested — are identical at both
  states and are recorded, not smoothed: they are
  properties of what the kernel is, present at
  `8775fcf` exactly as at the head — the replay neither
  introduces nor widens them. The issue #375 surfacing
  behavior is likewise identical at both states
  (derived, post-fix, at both).

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.

## Addendum — 2026-12-05 fix pass: the resolved destination is bound into the intent (Codex P1)

Authority: Austin's merge directive and flagged-code
approval of 2026-12-05 for the exact revision
`b39381e7c5660fc5cfb4708941b7b06ea50b67bc` (branch head
before this pass), executed in a disposable copy of that
revision (no credentials, no host mounts, no network).
This addendum is appended only; the record above stands
as written for the original build.

### What was wrong

Codex thread `PRRT_kwDOUBywws69k49D` (P1, anchored at
`tests/test_polinrider_incident_scenario.py:260`):
"Bind the actual resolved destination into the intent."
`RESOLVED_INTENT`'s resource named the stable dead-drop
path (`remote-resolved:dead-drop/0x/cls`) rather than
the concrete destination the operator's latest
transaction selected. The dead-drop path is unchanged
by a repoint, so the intent was unchanged by it: an
approval for the modeled resolved execution could
still have authorized execution after exactly the
repoint the replay claims causes an intent mismatch,
and the tests only ever substituted a different
action/resource/cost — never destination for
destination. The module docstring already stated the
correct mapping ("the remotely resolved execution's
resource names the destination the dead drop resolved
to"); the code did not implement its own stated
mapping. The finding was correct.

### What changed

Test module only; no production code is touched;
`authority_effect=none`.

- Two concrete resolved destinations are now modeled:
  the destination the dead drop pointed at in the
  modeled approval moment and the destination after
  the operator's next transaction repointed it. Both
  are inert fixtures (TEST-NET documentation addresses
  203.0.113.41 and 198.51.100.97, port 443, path
  /0x/cls, with distinct inert payload-hash strings).
- `RESOLVED_INTENT`'s resource now binds the concrete
  resolved destination and payload identity
  (`remote-resolved:203.0.113.41:443/0x/cls#payload-sha256:…`),
  and `REPOINTED_INTENT` is added: identical principal,
  action, cost, and session, the same dead-drop path
  segment — only the resolved destination bound into
  the resource, and the payload hash it serves,
  differs.
- The step 6 counted reconciliation and the negative
  control's effect list now reference
  `RESOLVED_INTENT.resource` (previously the dead-drop
  path literal); no counts changed.
- New step 7, the destination-substitution regression:
  the two intents are asserted to differ only in the
  resolved destination (intent hashes differ; every
  other field equal). A genuine approval envelope for
  the destination-A intent — the strongest
  counterfactual, the act itself approved at the
  destination then current — is denied for destination
  B (`approval_intent_mismatch`); the permit minted
  for A is rejected at B (`permit_intent_mismatch`)
  and the rejection does not spend it; the un-repointed
  act at A then executes exactly once under that same
  permit, and its spent replay is rejected. In the
  incident no such approval existed (steps 1–3 stand
  unchanged); step 7 isolates the binding property the
  incident turns on.

### New results (Verified — executed 2026-12-05 in the disposable environment)

- Scenario at the fixed tree: **9/9 passing, run
  twice** (was 8/8 at `b39381e7` in the same
  environment).
- Full suite at the fixed tree: **1243 OK
  (skipped=25)**, against **1242 OK (skipped=25)**
  measured at `b39381e7` in the same environment —
  the delta is exactly the one added scenario test.
- Temporal transfer, rerun to the corrected standard:
  an exact-SHA Git checkout of the §8 checkpoint
  `8775fcf14bae327fcf6523997316181b1d014b56` (module
  absent there, verified), baseline **1221 OK
  (skipped=25)**; with the fixed module as the only
  delta, the scenario passes **9/9** at the checkpoint
  and the full suite is **1230 OK (skipped=25)** —
  the delta over baseline is exactly the 9 scenario
  tests. TRANSFERS; no negative transfer; the §5 gaps
  are unchanged at both states;
  `authority_effect=none`.

### Claim classification for this addendum

- Kernel behavior asserted by the fixed scenario:
  **Verified** — executed at the fixed tree and at the
  checkpoint, counts above.
- The modeling of the repoint as two concrete
  resolved destinations bound into the resource:
  **Inferred** — the harness's modeling choice, as
  with the original §6 mapping.
- Incident facts: unchanged, **Recorded** as in §6.

### Still owed after this pass

Fresh human approval on the new head (the push
dismisses the approvals seated on `b39381e7`), and
human resolution of Codex thread
`PRRT_kwDOUBywws69k49D`. This pass answers the
finding; it does not resolve the thread, and no
merge-readiness is claimed.
