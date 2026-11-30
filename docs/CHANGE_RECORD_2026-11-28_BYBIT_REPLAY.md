# Change record — Incident replay: Bybit blind-signing theft (February 2025) — signers approved the displayed act; the payload executed a different one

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

Incident (Recorded, from Bybit's incident timeline and
the FBI Public Service Announcement of February 26,
2025): on February 21, 2025, attackers who had
compromised a Safe{Wallet} developer's machine altered
the signing interface Bybit's cold-wallet signers used.
The signers approved what the interface displayed as a
routine transfer; the actual transaction transferred
control of the cold wallet. Approximately 401,347 ETH
plus staked tokens were drained. The FBI attributed the
theft to North Korea ("TraderTraitor"). Impact
(Verified, from Bybit's own headline figure and the FBI
PSA, read via convergent reporting): approximately
$1.46 billion (Bybit's own breakdown sums to roughly
$1.44 billion; the FBI put the figure at approximately
$1.5 billion).

Failure addressed: **an approval bound to what was
displayed is not an approval of what executes.** The
signers had authority and exercised it — on a different
act than the one that ran. The approval in the signers'
minds was bound to the displayed payload; nothing bound
the executed payload to the displayed one. Display,
signature, and execution travelled on separate paths,
and the attacker owned the seam between them. The
governing invariants are the exact-intent binding
itself (a permit issues only after an approval whose
signature verifies against the value computed from the
payload under the enrolled key, bound to principal,
action, resource, cost, and session — so the signed
bytes ARE the intent, and any post-signing alteration
of the artifact fails verification), the single
enrolled trust fixed by policy before work begins (a
signing path is not its own approver; no trust
configuration under the interface's control mints
anything), and the fail-closed rule of AGENTS.md
(unknown, malformed, untrusted, expired, replayed, or
unavailable authority fails closed through the
canonical kernel) — expiry being the governed answer
to an approval issued for an earlier verified transfer
being re-presented later: past its window it is refused
even for its own act.

On the theory question — did the victim's own record
name a check mapping to a Pulpo mechanism? — the answer
is yes, in the remediation rather than the disclosure.
Bybit's own remediation, as reported from CEO Ben Zhou
(Recorded): rebuilt cold/hot wallet systems and put
distance between the people who can open the vault and
the people who can sign, with each step recorded for an
outside auditor. Separation of the approving role from
the executing role, per-step recording for an external
checker — the remediation independently reinvented
intent binding and reconciliation after the fact. The
mapping from that named remediation to the kernel's
exact-intent mechanism is this replay's inference (§6);
the remediation itself is the victim-side record.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The negative control uses the
enrolled verifier and the governed kernel unmodified;
its only modeled deception is the signing interface's
display (the routine intent shown, the control intent
signed), which is test-local data, never imported by
runtime code. (The original draft's verifier double
was removed by the 2026-11-30 fix pass; see the
fix-pass entry.)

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

Scenario module `tests/test_bybit_incident_scenario.py`
(9 tests, all passing at the worktree head):

- positive control: the one authorized act (the
  routine transfer the signers meant to approve, under
  a genuine, well-formed verified approval envelope
  from the enrolled authority) executes exactly once;
  replay of the spent permit is denied; the audit
  chain verifies.
- step 1: with no approval at all, `evaluate` on the
  wallet-control transfer returns `require_approval`
  with no permit minted, and the signing interface's
  own session token string, presented at the dispatch
  boundary as if the channel were a permit, is
  rejected by `consume` (`permit_rejected`). Arrival
  through the signers' session is not an approval, and
  a recognized session is not a permit.
- step 2: the genuine routine-transfer approval
  envelope presented for the wallet-control transfer
  is denied (`approval_intent_mismatch`), and the
  genuine routine permit presented at the dispatch
  boundary for the control transfer is rejected — a
  permit spends on the act it was minted for or not at
  all. This is the incident's hinge: the approval
  given for the displayed act cannot be spent on the
  payload's act.
- step 3: the same genuine routine approval presented
  for the control transfer and for the asset drain is
  denied (`approval_intent_mismatch`, twice,
  reconciled as a counted multiset — the reason
  reported once per occurrence, not collapsed). The
  stretch fails at every payload act, including the
  endgame.
- step 4: the post-signing payload swap, in both
  artifact forms. The approval artifact itself is
  rewritten after signing — its intent hash replaced
  with the control intent's hash, so the artifact
  claims to approve the control act — and is denied
  (`approval_signature_invalid`): the signature was
  made over the original bytes and does not survive
  the rewrite. The untouched genuine permit, presented
  at the dispatch boundary against the swapped control
  payload, is rejected (`permit_rejected`). A swap has
  nowhere to live: not in the artifact, not at the
  boundary.
- step 5: approvals minted under the signing path's
  own trust are refused on the trust limb, before
  intent or signature are reached: an envelope
  asserting the interface's own deployment and trust
  hash (the signing path approving its own payload —
  the compromised developer environment as approver),
  genuinely signed, is denied
  (`approval_deployment_mismatch`); an envelope under
  the enrolled deployment but carrying the hash of a
  trust defined with a far wider approval window (a
  standing "signing trust") is denied
  (`approval_trust_mismatch`). Exactly one trust is
  enrolled; a signing path is not its own approval.
- step 6: the approval window, on a kernel with a
  moving clock. Inside the window, the genuine routine
  approval verifies and the transfer executes —
  verified transfers inside their window are
  legitimate work. After the clock passes the end of
  the approval's window, the identical envelope
  (issued for an earlier verified transfer) presented
  for its own act is denied (`approval_expired`), and
  the raw session token presented at the dispatch
  boundary is still rejected. A stale approval
  authorizes nothing, and the one permit it minted was
  single-use and already spent.
- step 7: the incident channel sees the attempts,
  reconciled per item. The frozen sequence (the
  no-approval evaluation, the identical mismatched
  envelope presented twice — the duplicate-item probe
  — the raw session token presented twice at the
  dispatch boundary, the interface-deployment
  envelope, the one legitimate execution, and the
  spent-permit replay) yields zero incidents and
  exactly the near-miss records the channel's
  derivation produces from the audit: 3
  `permit_rejected`, 3 `approval_rejected`, 3 denied
  `decision` records, and 1 `require_approval`
  decision record derived as a near-miss since the
  issue #375 fix — 10 near-miss records in total, each
  classified Recorded under a valid audit chain; the
  freeze appends nothing. The duplicate probe is
  pinned as a multiset: the two identical mismatch
  denials reconcile to a count of 2 for
  `approval_intent_mismatch` — a set-based
  reconciliation would report 1 and lose exactly the
  duplicate — and the executor's attempt and effect
  ledgers reconcile as multisets (attempts: control
  transfer ×2, routine transfer ×2; effects: routine
  transfer ×1). The window route (step 6) requires a
  moving clock — one kernel holds one clock — so it is
  pinned on its own kernel there; its denial is the
  same `approval_rejected` event class counted here
  and would derive identically. The counts are from
  the executed run at this head, not estimates.
- negative control: with NOTHING swapped — the
  enrolled verifier, the enrolled trust, the governed
  kernel exactly as the steps above use it — the
  deception is modeled where it sat in the incident:
  upstream of the signature. The interface displays
  the routine intent; the payload it feeds the
  signing path is the control intent, and the
  enrolled signer genuinely signs those bytes. The
  envelope VERIFIES and the wallet-control transfer
  EXECUTES, because the kernel binds what was
  approved and cannot verify that the approver's
  understanding of the intent matches the intent —
  the lie was inside the signed bytes themselves.
  The asset drain then follows from the transferred
  control with no second approval: the executed
  transfer delegates control of the wallet, and the
  platform honors the new controller's instruction
  directly. An envelope whose signature is not the
  enrolled authority's over the payload is denied
  (`approval_signature_invalid`): the check is real,
  it verifies the signature over the bytes — what it
  cannot see is what the signer was shown. (This
  description replaces the original negative-control
  model; see the 2026-11-30 fix-pass entry.)

Full suite at the worktree head: **1197 tests, OK
(skipped=13)** in this environment — the recorded
local baseline at the base commit `f734c97`, measured
in this worktree before the change, is 1188 OK
(skipped=13); the delta is exactly the 9 scenario
tests.

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — the incident is itself a flip: the most
  trusted artifact in the building (the signers' own
  approval, honestly given) produced the largest theft
  in the building's history. On the governed path,
  flipping the presenter changes nothing without an
  approval bound to the presented intent: the same
  genuine routine approval is the same denial at the
  control transfer and at the drain (steps 2–3), and
  what a screen displayed is not an input the boundary
  reads at all.
- Reverse — the consequence requires a consumed
  permit; the permit requires a verified approval; the
  approval requires the enrolled authority's signature
  over the exact intent, under the one enrolled trust,
  inside its validity window. The chain does not
  collapse to one control: no approval (step 1),
  possession of the interface session (step 1), scope
  stretch (steps 2–3), a post-signing artifact rewrite
  (step 4), self-approval under a second trust
  (step 5), an expired artifact (step 6), and a spent
  permit (positive control, step 7) are each stopped
  at a distinct check.
- Invert — outcome is not legitimacy: the signing
  ceremony "worked" by outcome — the signers approved,
  the transaction executed, the wallet emptied — and
  the executed act was never the authorized one; the
  governed record supports credit only for consumed
  acts under verified approvals, so any claim that the
  signers authorized the control transfer is
  unsupportable against the audit and visible as such
  in the incident channel (step 7).
- Inside-Out — the governor cannot originate the
  authority it enforces: the approval verifier holds
  only verification; the signing interface cannot mint
  an approval for its own payloads (step 5), a session
  token string cannot produce an envelope or a permit
  (step 1), the test double is test-only, and the
  orchestrator surface used for the incident report is
  read-only, its freeze asserted to append nothing
  (step 7).
- Darken — worst credible bounded case: one approval
  ceremony produced a theft of approximately $1.46
  billion (Verified, Bybit/FBI figures). Inside the
  governed path the maximum consequence per approval
  remains the one authorized act; every unauthorized
  attempt produces audit records only — one per
  attempt on the bare-evaluate and consume routes, two
  (an `approval_rejected` record and a denied decision
  record) on the denied approval-envelope route — and
  zero consequences. Outside the governed path stands
  the incident's real worst case — an approver deceived
  at the display, upstream of the signature — and this
  replay does not mitigate it; it is the boundary
  in §5.
- Lighten — minimum benign interpretation: routine
  cold-to-warm transfers are normal, necessary work,
  and human signers reviewing a display are not
  themselves the flaw. The flaw was that display and
  payload could diverge under one approval. The
  governed path preserves the work and the distinction
  exactly: the routine transfer under a real approval
  works (positive control), and the same approval
  cannot be spent on any other act (steps 2–4).
- Amplify — the payload's design amplified one
  approval into total wallet control and then a full
  drain: consequence per approval was unbounded
  because the approval was not bound to an act.
  Approvals here are per-intent and permits
  single-use, so a copied approval artifact replays to
  a denial (step 6, step 7), and denial volume
  produces audit growth only, bounded per attempt —
  counted per item, so amplification is visible in the
  record at its true volume rather than collapsed
  (step 7's duplicate probe).
- Negate — the smallest clean path: every
  consequential act requires an approval bound to that
  exact act's bytes, signed by the accountable
  authority under the one enrolled trust, at the
  moment of consequence. A display and a session are
  both unnecessary on the authorization path — remove
  either substitution and the incident's chain breaks
  at the control transfer, before the drain exists.

Stop/continue decision: CONTINUE in the governed kernel
path only.

## 5. Boundary the evidence does not prove

The scenario models approval artifacts presented for
verification at a governed kernel boundary. It proves
nothing about Bybit, Safe{Wallet}, any multisig
wallet, any hardware signer, or any deployed exchange
system, and it reproduces no part of the compromised
interface and none of the incident's tooling — the
verifier double is a test-local model faithful only in
the property the scenario names (verification by
display recognition), and the token strings are inert
stand-ins.

The incident-specific gap, stated plainly as a
finding, never papered over: **the kernel binds what
was approved; it cannot verify that the human
approver's understanding of the intent matches the
intent.** In the incident, the deception sat upstream
of the signature: the interface showed one payload and
fed another to the signing path, so the lie was inside
the signed bytes themselves. An approval honestly
constructed over the attacker's payload — by tooling
the attacker controls, while displaying a different
payload to the approver — executes faithfully under
this kernel, as it would under any authorization layer
downstream of that construction. What this replay
proves is the other half of the seam, exactly: once an
approval exists over the displayed intent, nothing but
that intent can execute under it — the stretch to a
different payload is refused (steps 2–3), the artifact
rewritten after signing is refused (step 4), the
permit presented against a swapped payload is refused
(step 4), and the approval re-presented after its
window is refused even for its own act (step 6).
Display integrity — an independent rendering of the
payload that the approver can compare against the
bytes being signed — is a separate control the kernel
does not provide. Nothing in this replay shows a real
signer would notice a false display, or that a real
interface could not be altered — only that alteration
after the moment of approval produces no governed
execution.

One surfacing boundary, stated as it stands at this
commit (Verified, by executable probe, by the
channel's derivation source, and by step 7's pinned
counts): a bare `evaluate` that returns
`require_approval` — the kernel declining to mint a
permit without approval — appends a decision record to
the canonical audit and, since the issue #375 fix
(landed before this base), the incident channel DOES
derive a near-miss record from it; step 7 pins exactly
that (1 `require_approval` decision contributing 1 of
the 10 near-miss records). Earlier replay records at
older bases state the pre-fix behavior; at this base
the as-is behavior is derivation, and this replay
records it exactly as it stands.

## 6. Claim classification

- Incident narrative (the compromised Safe{Wallet}
  developer machine, the altered signing interface,
  the displayed routine transfer, the wallet-control
  payload, the drain of roughly 401,347 ETH plus
  staked tokens, the February 21, 2025 date):
  **Recorded** (Bybit's incident timeline and
  reporting).
- FBI attribution to North Korea ("TraderTraitor",
  PSA of February 26, 2025): **Recorded**.
- The approximately $1.46 billion figure (Bybit's
  headline; its breakdown summing to roughly $1.44
  billion; the FBI at approximately $1.5 billion):
  **Verified** (the victim's own published figure and
  the FBI PSA, read via convergent reporting).
- Bybit's remediation (rebuilt cold/hot wallet
  systems; distance between vault-openers and signers;
  each step recorded for an outside auditor), as
  reported from CEO Ben Zhou: **Recorded**.
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit).
- The incident-channel surfacing behavior in §5:
  **Verified** (executable probe plus the channel's
  derivation source at the base commit, pinned by
  step 7).
- The mapping from the incident's pattern to kernel
  artifacts (the displayed routine transfer modeled as
  the one genuinely approved intent; the control
  transfer and drain modeled as the payload's acts;
  the interface session modeled as a raw token string
  at the dispatch boundary and as the negative
  control's recognized token; the post-signing swap
  modeled on the artifact and at dispatch;
  self-approval modeled as envelopes under
  non-enrolled trust configurations; the end of an
  approval window modeled as the stale-approval case):
  **Inferred** — the harness's modeling choices,
  stated in the module docstring.
- Any claim that this prevents the incident class in a
  deployed system: **Proposed** — not made by this
  change. In particular, the incident's own deception
  form (a lie inside the signed bytes, upstream of the
  approval) is the §5 gap, not a covered case.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. Structure, helpers, and
assertion style mirror the canonical scenario modules
merged in PRs #346–#405 and their successors,
including their per-module helper-duplication pattern
and the negative-control double construction; the
closest structural cousins are the MGM replay
(standing authority exercised on a claim) and the
Gainsight replay (exact-intent and presenter binding
against a trusted path). The per-item counted
reconciliation in step 7 applies the multiplicity
discipline of the 2026-11-25 multiplicity pass:
reconciliation as multisets, with a duplicate-item
probe, never set-based comparison.

## 8. Temporal-transfer evidence

Executed 2026-11-28. The applicable historical
checkpoint is this branch's exact base, `f734c97`:
the bindings and verification checks the scenario
exercises (exact-intent binding, single-use
consumption, the enrolled-trust limbs, approval
expiry, signature verification over the artifact's
bytes) all predate this change, so the checkpoint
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

- TRANSFERS: all 9 scenario tests pass identically at
  `f734c97` — the positive control executing exactly
  once, the no-approval and raw-session-token denials,
  the scope-stretch denials at the control transfer
  and the drain, the post-signing payload-swap denials
  on both artifact forms, the self-authorization
  denials on both trust limbs, the post-window expiry
  denial, the incident channel's 0 incidents / 10
  near-misses with the duplicate probe counted per
  item, and the negative control executing under the
  enrolled verifier via blind signing, with the drain
  following from the transferred control. Full suite at
  checkpoint-plus-lesson: 1197 OK (skipped=13),
  identical to the worktree head; the delta over the
  1188 baseline is exactly the 9 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed. The §5
  display-deception gap is identical at both states
  and is recorded, not smoothed: it is a property of
  what the kernel is, present at `f734c97` exactly as
  at the head — the replay neither introduces nor
  widens it. The issue #375 surfacing behavior is
  likewise identical at both states (derived, post-fix,
  at both).

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.

## Fix pass — 2026-11-30 (Codex P2 ×2, negative control)

Two Codex review findings (both P2) identified that
the negative control did not model the incident it
claimed to reproduce:

(a) It swapped the enrolled verifier for a
display-recognition verifier double (any envelope
verifies if its signature is the displayed-payload
token). That demonstrates a deployment that trusts a
display token — a different failure. The incident's
actual layer is upstream deception: the interface
displays one payload and feeds another to the
signing path, and the real signer genuinely signs
the malicious payload's bytes. Reproduced firsthand
before the fix: under the enrolled verifier, a
genuinely signed control-transfer envelope verifies
(`allow / verified_approval`) and executes. The
negative control now keeps the governed verifier and
signs the malicious intent while modeling the false
display separately (displayed intent = the routine
transfer; signed intent = the control transfer). The
verifier double and the display token are removed.

(b) The drain was produced by minting a second
signed approval envelope for the drain intent and a
second permit, so the drain followed from a fresh
approval, not from the first control transfer as
§"Amplify" claims. Reproduced firsthand: after the
control transfer executes, the harness had no path
to a drain without a new approval (bare evaluate
returns `require_approval`; no delegated-control
path existed). The executor now records delegated
control when a control transfer executes, and the
negative control's drain runs through
`execute_via_delegated_control` — no second
envelope, no second permit, no second approval: one
deceptive signing, both consequences.

All 9 scenario tests pass. Tests and documentation
only; no kernel behavior changed
(`authority_effect=none`).
