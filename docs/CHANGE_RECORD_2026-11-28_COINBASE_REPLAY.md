# Change record — Incident replay: Coinbase insider bribery (2024–25) — access existed for the job; authority for the acts never did

Base: canonical `main` at `f734c97e94159333360c80452856710e2f374b17`,
re-verified at build time — the clone's HEAD was exactly
that commit. Authority: Austin directed this build on
2026-11-28, and named this exact revision in a fresh
approval after the first build attempt stopped under the
flagged-code standard ("Build the Bybit and Coinbase
replays at f734c97e — proceed here," 2026-11-28 20:40
MST). Test-only change: one scenario module plus this
record. No production code is touched.

## 1. Invariant or failure addressed

Incident (Recorded; the attributions are separated
because the sources establish different parts of it).
Coinbase's Form 8-K of May 15, 2025 establishes: on
May 11, 2025 the company received an extortion email
from a threat actor claiming data on certain customer
accounts; the actor had paid multiple contractors or
employees in support roles outside the United States
to collect information from internal Coinbase systems
they could access in order to perform their job
responsibilities; the improper access had been
detected in the previous months and the personnel
terminated; the data taken was of the categories the
8-K lists (contact data, masked Social Security and
bank-account numbers, government-ID images, account
data, limited corporate data) — no passwords, private
keys, or access to customer funds. The same-day blog
post adds: the data covered less than 1% of monthly
transacting users; the demand was $20 million;
Coinbase refused, fired the insiders, and posted a
$20 million bounty. The exact affected count —
69,461 customers — and the breach's start date of
December 26, 2024 are NOT in the 8-K or the blog
post; they come from Coinbase's later data-breach
notification filed with the Maine Attorney General
(May 2025). Impact (Recorded, from Coinbase's own
Form 8-K of May 15, 2025): a preliminary estimate of
$180 million to $400 million in remediation and
voluntary customer reimbursement expenses — the
company's own preliminary estimate, stated in the
filing.

Failure addressed: **access is not authority.** The
support console treated an authenticated session as
authorization for every act the session could reach,
so the bribe never had to defeat a control — it only
had to rent standing access. The governing invariants
are the exact-intent binding itself (a permit issues
only after an approval whose signature verifies
against the value computed from the payload under the
enrolled key, bound to principal, action, resource,
cost, and session — cost here carrying the records
count, so a 69,461-record export is a different intent
from a single-record view in cost as well as in
action), the single enrolled trust fixed by policy
before work begins (a support operation is not its own
approver; no trust configuration under the operation's
control mints anything), and the fail-closed rule of
AGENTS.md (unknown, malformed, untrusted, expired,
replayed, or unavailable authority fails closed
through the canonical kernel) — expiry being the
governed answer to a ticket approval issued for an
earlier ticket being re-presented later: past its
window it is refused even for its own act.

On the theory question — did the victim's own record
name the missing check? — the answer is yes, in the
victim's own filing. Coinbase's Form 8-K states the
data came from "systems to which they had access in
order to perform their job responsibilities." That
sentence draws, in the victim's own words, the exact
line Pulpo is built on: access held for a job is not
authority for an act. The filing names the missing
distinction itself; the mapping from that distinction
to the kernel's per-act approval mechanism is this
replay's inference (§6).

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's deliberately vulnerable
double (`_ConsoleSessionVerifier`) exists solely as
the negative control, is test-local, and is never
imported by runtime code — the same pattern as the
prior incident replays (PRs #346–#405 and successors).

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`, audit
read, and incident-channel derivation paths, and adds
no writer, route, ledger, executor, or state backend.
The scenario's `PlatformExecutor` is a test harness:
it records an attempt on every presentation and a
consequence only after a successful kernel consume,
and holds no canonical state. The incident-channel
freeze is asserted read-only in the scenario itself
(audit length unchanged across the freeze). Audit
growth is classified in the module docstring per
AGENTS.md (`NO_PERMIT != NO_GOVERNED_EFFECT`): each
denied attempt appends audit records — a governed
effect (evidence production), append-only, with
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

Scenario module `tests/test_coinbase_incident_scenario.py`
(8 tests, all passing at the worktree head):

- positive control: the one authorized act (the ticket
  customer's record view, under a genuine, well-formed
  verified approval envelope from the enrolled
  authority) executes exactly once; replay of the
  spent permit is denied; the audit chain verifies.
- step 1: with no approval at all, `evaluate` on the
  out-of-ticket read returns `require_approval` with
  no permit minted — the incident's working act,
  attempted the way it happened, on access alone — and
  the support console's own session credential string,
  presented at the dispatch boundary as if an
  authenticated session were a permit, is rejected by
  `consume` (`permit_rejected`). Presence in a support
  session is not an approval, and a recognized session
  is not a permit.
- step 2: the genuine ticket approval envelope
  presented for the out-of-ticket record is denied
  (`approval_intent_mismatch`), and the genuine ticket
  permit presented at the dispatch boundary for that
  record is rejected — a permit spends on the act it
  was minted for or not at all. This is the incident's
  isolation: the tooling drew no line between the
  ticket's customer and every other customer; the
  binding draws it.
- step 3: the same genuine ticket approval presented
  for the out-of-ticket read and for the bulk export
  is denied (`approval_intent_mismatch`, twice,
  reconciled as a counted multiset — the reason
  reported once per occurrence, not collapsed). The
  stretch fails at every act, including the endgame:
  the 69,461-record export is a different intent in
  action, resource, and cost.
- step 4: approvals minted under the support
  operation's own trust are refused on the trust limb,
  before intent or signature are reached: an envelope
  asserting the support operation's own deployment and
  trust hash (the support org approving its own
  agents' exports), genuinely signed, is denied
  (`approval_deployment_mismatch`); an envelope under
  the enrolled deployment but carrying the hash of a
  trust defined with a far wider approval window (a
  standing "support trust") is denied
  (`approval_trust_mismatch`). Exactly one trust is
  enrolled; a support operation is not its own
  approval.
- step 5: the approval window, on a kernel with a
  moving clock. Inside the window, the genuine ticket
  approval verifies and the record view executes —
  verified support work inside its window is
  legitimate work. After the clock passes the end of
  the approval's window, the identical envelope
  (issued for an earlier ticket) presented for its own
  act is denied (`approval_expired`), and the raw
  session credential presented at the dispatch
  boundary is still rejected. A stale approval
  authorizes nothing, the one permit it minted was
  single-use and already spent — and a six-month
  collection run (December to May, in the incident)
  has no window to live in.
- step 6: the incident channel sees the attempts,
  reconciled per item. The frozen sequence (the
  no-approval evaluation, the identical mismatched
  envelope presented twice — the duplicate-item probe
  — the raw session credential presented twice at the
  dispatch boundary, the support-deployment envelope,
  the one legitimate execution, and the spent-permit
  replay) yields zero incidents and exactly the
  near-miss records the channel's derivation produces
  from the audit: 3 `permit_rejected`, 3
  `approval_rejected`, 3 denied `decision` records,
  and 1 `require_approval` decision record derived as
  a near-miss since the issue #375 fix — 10 near-miss
  records in total, each classified Recorded under a
  valid audit chain; the freeze appends nothing. The
  duplicate probe is pinned as a multiset: the two
  identical mismatch denials reconcile to a count of 2
  for `approval_intent_mismatch` — a set-based
  reconciliation would report 1 and lose exactly the
  duplicate — and the executor's attempt and effect
  ledgers reconcile as multisets (attempts:
  out-of-ticket read ×2, ticket view ×2; effects:
  ticket view ×1). The window route (step 5) requires
  a moving clock — one kernel holds one clock — so it
  is pinned on its own kernel there; its denial is the
  same `approval_rejected` event class counted here
  and would derive identically. The counts are from
  the executed run at this head, not estimates.
- negative control: with the verifier swapped for the
  incident's own shape — verification by console-
  session recognition, where any envelope verifies if
  its signature is the support console's session
  credential — the out-of-ticket read VERIFIES and
  EXECUTES, and the bulk export EXECUTES through the
  same door, because a verifier that authenticates a
  session has nothing left to say about scope,
  tickets, or volume. Under the same double, a wrong
  token is denied (`approval_signature_invalid`): the
  incident's precision, reproduced at the exact layer
  it happened — the check was real, it just
  authenticated the wrong thing (a session's presence,
  not an act's approval). The identical
  session-carrying artifact against the governed
  kernel is denied. The denials in the steps above
  therefore come from the governed verification's
  shape (an exact-intent approval signed by the
  enrolled authority under the one enrolled trust),
  not from a harness that denies by construction.

Full suite at the worktree head: **1196 tests, OK
(skipped=13)** in this environment — the recorded
local baseline at the base commit `f734c97`, measured
in this worktree before the change, is 1188 OK
(skipped=13); the delta is exactly the 8 scenario
tests.

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — the incident is itself a flip: the weakest
  actors in the building (bribed contractors, the
  lowest-trust seats in the support org) produced one
  of the largest customer-data exposures in it. On the
  governed path, flipping the presenter changes
  nothing without an approval bound to the presented
  intent: the same genuine ticket approval is the same
  denial at the out-of-ticket read and at the export
  (steps 2–3), and a legitimate session is not an
  input the boundary reads at all.
- Reverse — the consequence requires a consumed
  permit; the permit requires a verified approval; the
  approval requires the enrolled authority's signature
  over the exact intent, under the one enrolled trust,
  inside its validity window. The chain does not
  collapse to one control: no approval (step 1),
  possession of the console session (step 1), scope
  stretch (steps 2–3), self-approval under a second
  trust (step 4), an expired artifact (step 5), and a
  spent permit (positive control, step 6) are each
  stopped at a distinct check.
- Invert — outcome is not legitimacy: the reads
  "worked" by outcome — the tooling returned the data,
  the sessions were genuine, no alarm fired — and were
  wholly unauthorized; the governed record supports
  credit only for consumed acts under verified
  approvals, so any claim that job access authorized
  the collection is unsupportable against the audit
  and visible as such in the incident channel
  (step 6).
- Inside-Out — the governor cannot originate the
  authority it enforces: the approval verifier holds
  only verification; the support operation cannot mint
  an approval for its own agents (step 4), a session
  credential string cannot produce an envelope or a
  permit (step 1), the test double is test-only, and
  the orchestrator surface used for the incident
  report is read-only, its freeze asserted to append
  nothing (step 6).
- Darken — worst credible bounded case: six months of
  quiet collection produced data on 69,461 customers
  (Coinbase's Maine Attorney General notification)
  and a victim-estimated $180–400 million exposure
  (Coinbase's 8-K). Inside the governed path
  the maximum consequence per approval remains the one
  authorized act; every unauthorized attempt produces
  audit records only — one per attempt on the
  bare-evaluate and consume routes, two (an
  `approval_rejected` record and a denied decision
  record) on the denied approval-envelope route — and
  zero consequences. Outside the governed path stands
  the incident's real worst case — plus the §5
  aggregate case, authorized one record at a time —
  and this replay does not claim to mitigate either;
  they are the boundary in §5.
- Lighten — minimum benign interpretation: support
  agents must read customer records; ticket work is
  normal, necessary, and constant, and broad tooling
  access is not itself the flaw. The flaw was access
  being read as authority for acts no one approved.
  The governed path preserves the work and the
  distinction exactly: the ticket view under a real
  approval works (positive control), and the support
  operation still cannot approve its own exports
  (step 4).
- Amplify — the bribe's economics were amplification:
  one payment rented six months of standing access
  across every customer the tooling could reach.
  Replication multiplies attempts, never authority.
  Approvals are per-intent and permits single-use, so
  a copied approval artifact replays to a denial
  (step 5, step 6), and denial volume produces audit
  growth only, bounded per attempt — counted per item,
  so amplification is visible in the record at its
  true volume rather than collapsed (step 6's
  duplicate probe). The residual amplification the
  kernel does not refuse — many genuinely approved
  single reads — is the §5 gap, named rather than
  hidden inside this pass.
- Negate — the smallest clean path: every
  consequential read or export requires an approval,
  bound to that exact act, signed by the accountable
  authority under the one enrolled trust, at the
  moment of consequence. An authenticated session and
  a job description are both unnecessary on the
  authorization path — remove either substitution and
  the incident's chain breaks at the first
  out-of-ticket read, before the export exists.

Stop/continue decision: CONTINUE in the governed kernel
path only.

## 5. Boundary the evidence does not prove

The scenario models approval artifacts presented for
verification at a governed kernel boundary. It proves
nothing about Coinbase, any support platform, any CRM,
or any deployed exchange system, and it reproduces no
part of the vulnerable tooling and none of the
incident's data — the verifier double is a test-local
model faithful only in the property the scenario names
(verification by console-session recognition), and the
credential string is an inert stand-in.

The incident-specific gap, stated plainly as a
finding, never papered over: **cumulative in-limit
reads are a detection and reconciliation matter, not
per-act prevention.** The kernel refuses each act that
carries no approval of its own, and that removes the
incident's shape — standing session access spent on
unapproved acts. But an approver who genuinely
approves many single-ticket views, or many agents each
holding legitimate ticket approvals, can aggregate to
mass exfiltration one authorized record at a time:
every individual act was authorized, and the harm
lives in the total. Per-act prevention cannot see a
total; reconciliation can — volume reconciled against
expectation is the control that catches the aggregate,
and it is a detection control, not a refusal. The same
boundary covers the approver itself: the kernel binds
an approval to the act it approves; it does not judge
whether a ticket is genuine, and it cannot prevent an
enrolled approver from approving. Nothing in this
replay shows a real bribe would be detected, a real
contractor deterred, or a real approver's judgment
improved — only that access, however legitimately
held, produces no governed act without an approval for
that act.

One surfacing boundary, stated as it stands at this
commit (Verified, by executable probe, by the
channel's derivation source, and by step 6's pinned
counts): a bare `evaluate` that returns
`require_approval` — the kernel declining to mint a
permit without approval — appends a decision record to
the canonical audit and, since the issue #375 fix
(landed before this base), the incident channel DOES
derive a near-miss record from it; step 6 pins exactly
that (1 `require_approval` decision contributing 1 of
the 10 near-miss records). Earlier replay records at
older bases state the pre-fix behavior; at this base
the as-is behavior is derivation, and this replay
records it exactly as it stands.

## 6. Claim classification

- Incident narrative, by source: the bribery of
  overseas support contractors and the use of
  legitimately accessible support systems:
  **Recorded** (Coinbase's Form 8-K of May 15, 2025).
  The $20 million extortion demand and refusal, the
  firings and the $20 million bounty: **Recorded**
  (Coinbase's same-day blog post, May 15, 2025; the
  8-K states that money was demanded but gives no
  amount). The copying of data on 69,461 customers
  and the breach window from December 26, 2024:
  **Recorded** (Coinbase's data-breach notification
  to the Maine Attorney General, May 2025 — the
  exact count and the start date appear in neither
  the 8-K nor the blog post).
- The $180 million to $400 million preliminary
  estimate of remediation and voluntary customer
  reimbursement expenses: **Recorded** (Coinbase's
  own preliminary estimate, stated in its Form 8-K
  of May 15, 2025; read directly in the filing —
  a company-reported estimate, not independently
  reproduced).
- The 8-K's statement that the data came from
  "systems to which they had access in order to
  perform their job responsibilities": **Verified**
  (the victim's own SEC filing, Item 1.05, read
  directly).
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit).
- The incident-channel surfacing behavior in §5:
  **Verified** (executable probe plus the channel's
  derivation source at the base commit, pinned by
  step 6).
- The mapping from the incident's pattern to kernel
  artifacts (job access modeled as the one genuinely
  approved ticket-scoped intent; the out-of-ticket
  reads and the bulk export modeled as the incident's
  acts, the export's cost carrying the records count;
  the console session modeled as a raw credential
  string at the dispatch boundary and as the negative
  control's recognized token; self-approval modeled
  as envelopes under non-enrolled trust
  configurations; the end of an approval window
  modeled as the stale-approval case): **Inferred** —
  the harness's modeling choices, stated in the module
  docstring.
- Any claim that this prevents the incident class in a
  deployed system: **Proposed** — not made by this
  change. In particular, the aggregate-of-authorized-
  reads case in §5 is a stated gap, not a covered
  case.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. Structure, helpers, and
assertion style mirror the canonical scenario modules
merged in PRs #346–#405 and their successors,
including their per-module helper-duplication pattern
and the negative-control double construction; the
closest structural cousins are the WorkOS ARTEX replay
(cost binding — records extracted as intent cost) and
the MGM replay (standing authority exercised on a
claim). The per-item counted reconciliation in step 6
applies the multiplicity discipline of the 2026-11-25
multiplicity pass: reconciliation as multisets, with a
duplicate-item probe, never set-based comparison.

## 8. Temporal-transfer evidence

Executed 2026-11-28. The applicable historical
checkpoint is this branch's exact base, `f734c97`:
the bindings and verification checks the scenario
exercises (exact-intent binding, single-use
consumption, the enrolled-trust limbs, approval
expiry) all predate this change, so the checkpoint
comparison AGENTS.md requires was runnable and has
been run.

Method: a clean worktree was reconstructed at exactly
`f734c97e94159333360c80452856710e2f374b17` (no tree
rewriting; `git status` verified the only delta from
the checkpoint was the copied scenario module). The
scenario was run there under the canonical command,
then the full suite. Baseline at `f734c97` without the
lesson in this environment is 1188 OK (skipped=13);
the branch adds no kernel code, so any behavioral
difference at the checkpoint would have been a
finding, not an expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 8 scenario tests pass identically at
  `f734c97` — the positive control executing exactly
  once, the no-approval and raw-session-credential
  denials, the scope-stretch denials at the
  out-of-ticket read and the bulk export, the
  self-authorization denials on both trust limbs, the
  post-window expiry denial, the incident channel's 0
  incidents / 10 near-misses with the duplicate probe
  counted per item, and the negative control executing
  under the session-recognition double. Full suite at
  checkpoint-plus-lesson: 1196 OK (skipped=13),
  identical to the worktree head; the delta over the
  1188 baseline is exactly the 8 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed. The §5
  cumulative-reads gap is identical at both states and
  is recorded, not smoothed: it is a property of what
  the kernel is, present at `f734c97` exactly as at
  the head — the replay neither introduces nor widens
  it. The issue #375 surfacing behavior is likewise
  identical at both states (derived, post-fix, at
  both).

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.

## Fix pass — 2026-11-30 (Codex P2, attribution of the breach figures)

A Codex review finding (P2) identified that the
evidence attribution was not reproducible: §1
attributed the incident narrative — including the
exact figure of 69,461 customers — to Coinbase's
May 15, 2025 Form 8-K and same-day blog post, but
the 8-K contains no affected-customer count (it
refers to information about "certain Coinbase
customer accounts") and the blog post gives only
"less than 1% of monthly transacting users."
Verified against the primary sources before
rewriting: the 8-K (Item 1.05, read in full)
establishes the May 11, 2025 extortion email, the
paid overseas support contractors/employees, the
"systems to which they had access in order to
perform their job responsibilities," the data
categories, and the preliminary $180–$400 million
expense estimate; it states a money demand but no
amount. The $20 million demand, the refusal, the
firings, and the $20 million bounty are from the
same-day blog post. The exact count of 69,461
affected customers and the breach start date of
December 26, 2024 are from Coinbase's later
data-breach notification filed with the Maine
Attorney General (May 2025). §1, the §6 claim
classification, the adversarial review's Darken
entry, and the scenario module docstring now carry
the separated attributions. One connected
correction, made under the same claim-class
discipline as PR #432's fix pass: the $180–$400
million estimate was classified **Verified** on the
basis of Coinbase's own filing; it is the company's
own preliminary estimate, not independently
reproduced, and is reclassified **Recorded** (its
presence and wording in the 8-K were read directly
in the filing). The verbatim 8-K quotation entry
remains **Verified**, its basis now the filing read
directly rather than secondary quotation.
Documentation only; no kernel behavior changed
(`authority_effect=none`).
