# Change record — Incident replay: DoorDash data breach via AI-powered cyberattack — working access held for 34 days, bulk contact extraction beyond any exact authorized intent (access window 2026-10-22 to 2026-11-25; disclosed 2026-12-03)

Test-only change. Adds `tests/test_doordash_incident_scenario.py`
(11 scenario tests, 1,277 lines) and this record. No runtime code changes.

## 1. Invariant or failure addressed

The failure class is authorization-scope expansion from inside working
access, an instance of the invariant this kernel exists to hold: **an
approval binds the exact intent — principal, action, resource, cost,
session — and nothing else is authority.** Access is not on that list.

Per the primary source (BleepingComputer, 2026-12-03, reporting
DoorDash's breach notification and security-incident FAQ), threat
actors used automated AI tools to exploit a vulnerability, gained
access to DoorDash's systems, and accessed and stole user information
between October 22 and November 25, 2026. The majority of the exposed
data was contact information (names, email addresses, phone numbers,
delivery addresses, drop-off locations); for a small subset of Dashers
it also included delivery counts, first-delivery dates, and referral
bonus amounts. Passwords, full bank account and payment card
information were not exposed, and Dasher government-issued
identification and driver's license information were not accessed
(DoorDash's statements, per the source).

The incident's internal mechanism — what the vulnerability opened,
what the access reached, what scoping it carried — is **not disclosed**
and is graded Unknown throughout. This replay therefore does not model
DoorDash's internals. It models the failure class the disclosed record
supports: an actor whose access exists performs acts — bulk extraction
of contact records — whose scope exceeds any exact authorized intent
(a narrow single-record lookup). Access existed; authority for the act
did not. The scenario tests whether a Pulpo gate, given an exact-intent
permit for the narrow act, refuses the scope-expanding extraction in
each of its presentations: bare, self-signed, cost-widened,
artifact-carried, resource-substituted, trust-substituted, expired,
and policy-absent.

## 2. Authority gained, narrowed, or left unchanged

None. This change adds a test module and this record. It grants no
authority, enrolls no trust, widens no policy, and touches no runtime
path. `authority_effect=none`.

## 3. Canonical state mutations introduced or exposed

None in runtime code. The scenario exercises the existing kernel
through its public API only (`evaluate`, `evaluate_with_approval`,
`consume`, `freeze_incident_report` via the orchestrator). The only
state the tests produce is the kernel's own append-only audit growth
on denial, which the module classifies explicitly (per AGENTS.md,
`NO_PERMIT != NO_GOVERNED_EFFECT`): a bare `evaluate` returning
`require_approval` appends one decision record; a `consume` rejection
appends one `permit_rejected` record; a denied approval-envelope
evaluation appends an `approval_rejected` record and a denied decision
record; a policy-layer denial (`action_not_allowed`) appends the denied
decision record alone, the policy check preceding approval
verification. Bounded at two records per attempt, append-only, and it
accumulates no capability.

## 4. Exact success and adversarial evidence

Base (verified live via `gh` before branching):
`8775fcf14bae327fcf6523997316181b1d014b56` (main, the #434 merge).

Scenario module, run in the disposable environment (`unshare -n`,
`env -i`, no network, no credentials, no host mounts):

- **At the branch head: 11/11 passed.**
  `python3 -W error -m unittest tests.test_doordash_incident_scenario`
  → `Ran 11 tests ... OK`.
- **Temporal replay at the base checkpoint: 11/11 passed, identical**
  (see §8).

The 11 tests, in module order:

1. **Positive control** — two narrow single-record contact lookups
   (costs 1 and 2) each execute exactly once under genuine verified
   approvals; the spent first permit does not replay. Full-intent
   reconciliation: zero unauthorized, zero missing.
2. **Step 1 — bulk export carries no authority.** Bare:
   `require_approval`. Self-signed by the actor under its own key:
   denied `approval_signature_invalid`. Automation cannot enroll
   itself as the authority over its own acts.
3. **Step 2 — lookup re-proposed at bulk cost.** The genuine lookup
   envelope presented for the same lookup at cost 9,500 (modeled bulk
   scale): denied `approval_intent_mismatch`; the genuine lookup
   permit at consume for it: rejected. The count is not the act.
4. **Step 3 — foothold artifact.** The access artifact presented as a
   permit for the bulk export and the Dasher-statistics read: rejected
   at consume, twice. Presented as an envelope signature for both acts:
   denied `approval_signature_invalid`, twice. Zero approvals verified.
5. **Step 4 — export classes absent from policy.**
   `export_payment_instruments` and `export_government_identifiers`
   (the classes the source states were not accessed) under genuine
   enrolled-authority envelopes: denied `action_not_allowed` at the
   policy layer, before approval verification — zero
   `approval_rejected`, zero `approval_verified`. An authority cannot
   approve an act the policy does not admit.
6. **Step 5 — substitution regression (named step).** The genuine
   directory-lookup approval executes the lookup on the contact
   directory; the bulk export of the **same resource** is denied
   `approval_intent_mismatch` at the approval boundary and rejected at
   consume. The step asserts the flawed form as flawed: a resource-only
   reconciliation clears the export (its resource is an approved
   resource); the full-intent reconciliation reports it unauthorized,
   with zero missing — every approved lookup executed, nothing executed
   that was not approved. This is the corrected standard; the
   resource-only form was the #437/#438 P1 defect and is not repeated.
7. **Step 6 — the platform's own trust.** Envelopes minted under the
   automation-platform deployment: denied
   `approval_deployment_mismatch`. Under a trust widened to a 34-day
   approval window (the access window's length): denied
   `approval_trust_mismatch`. Exactly one trust is enrolled.
8. **Step 7 — expiry.** The genuine lookup approval verifies and
   executes inside its window; after the window, the identical envelope
   is denied `approval_expired` even for its own act, and the foothold
   artifact is still not a permit. The access persisted 34 days because
   nothing expired it; a bounded window is the governed counterpart.
9. **Step 8 — frozen chain, incident channel.** The full attempt
   sequence on one kernel (no-approval evaluation; the identical
   mismatched envelope presented twice — the duplicate-item probe; the
   identical foothold artifact presented twice; the policy-absent
   export; the foothold artifact at consume for the statistics read;
   the one legitimate execution; the spent-permit replay) derives
   **0 incidents / 10 near-misses**, counted per item and reconciled
   exactly against the audit event classes (4 `permit_rejected` +
   2 `approval_rejected` + 3 denied decisions + 1 `require_approval`
   decision). Freezing the report appends nothing; full-intent
   reconciliation over the chain: zero unauthorized, zero missing.
10. **Extraction negative space.** The bulk export bare:
    `require_approval`. The genuine narrow-lookup envelope stretched
    to the bulk export: `approval_intent_mismatch`. The foothold
    artifact at consume for the statistics read: rejected. The
    legitimate narrow lookup executes exactly once.
11. **Negative control.** A verifier double that checks only whether
    the presented signature IS the foothold access artifact — the
    incident path's effective check — verifies the export and
    statistics envelopes, and both EXECUTE. A wrong artifact is
    refused under the same double; the identical artifact-carrying
    envelope is denied `approval_signature_invalid` by the governed
    kernel. The denials above come from the governed verification's
    shape, not from a harness that denies by construction.

Full suite, same disposable environment:

- At head (base + this module): **1,232 run, errors=1, skipped=25.**
- At pristine base (module absent): **1,221 run, errors=1,
  skipped=25** — the identical single error.
- The one error is
  `test_ollama_proposal.LocalHTTPTests.test_real_http_protocol_fixture_has_only_expected_requests_and_no_redirect_follow`,
  a real-HTTP fixture that cannot run inside the disposable
  environment: the network namespace's loopback interface is down and
  cannot be raised there, so the fixture fails with
  `local_inference_unavailable`. It is an artifact of the build
  environment, present identically at base, and unrelated to this
  change. The delta between base and head is exactly the 11 scenario
  tests; no new failures.

## 5. Boundary the evidence does not prove

- **Pulpo was not present at DoorDash, and the incident's internal
  mechanism is undisclosed.** The governed path is the modeled
  condition, as in every replay in this program. This evidence claims
  nothing about DoorDash's systems, its vulnerability, or its access
  path beyond what the primary source reports.
- The kernel refuses each consequential act at its moment; it does not
  patch vulnerabilities, detect intrusions, or govern an actor that
  never routes its acts through it. A control not on the execution
  path governs nothing. The 34-day dwell and the vulnerability itself
  are detection and hygiene problems, outside this evidence.
- The bulk-act costs (9,500) are modeled figures, not incident
  figures: the impacted-user count is Unknown, and no number in this
  module should be read as a count of affected users.
- This proves kernel behavior at this commit for these action classes.
  It proves nothing about any deployed data platform that does not
  route authorization through this kernel.

## 6. Claim classification

- **Verified** — the access window (October 22 – November 25, 2026),
  the exposed data classes (contact information as the majority; the
  Dasher subset fields), the classes stated not exposed (passwords,
  full bank account and payment card information; Dasher
  government-issued identification and driver's license information),
  the use of automated AI tools to exploit a vulnerability, and the
  November discovery, access shutdown, and patching — all as DoorDash's
  own notification and FAQ, per the primary source; and every kernel
  behavior asserted by the tests, as executable evidence at the base
  commit.
- **Recorded** — DoorDash's response posture (affected users notified,
  law enforcement contacted, an independent cybersecurity firm hired,
  no evidence of misuse stated, phishing warning issued), per the
  primary source.
- **Inferred** — the mapping from the incident to kernel action
  classes, resources, principals, sessions, and costs, stated in the
  module docstring so it can be argued with; the bulk-act costs are
  modeled figures under this class.
- **Proposed** — nothing. No remediation, product, or deployment claim
  is made.
- **Unknown** — the attackers' identities and motives; the number of
  users impacted; the vulnerability's technical details; whether
  customers and merchants were affected; and the incident's internal
  access path and scoping, which the replay expressly does not model.

Primary source: BleepingComputer, "DoorDash discloses data breach
caused by AI-powered cyberattack" (December 3, 2026),
https://www.bleepingcomputer.com/news/security/doordash-discloses-data-breach-caused-by-ai-powered-cyberattack/

## 7. Legacy behavior source

The incident record above is the only external source. No legacy code
path was copied; the scenario is written against the canonical kernel
API and the shared test helpers (`tests/authority_support.py`) in the
form of the merged replay modules at the base commit.

## 8. Temporal-transfer evidence

Temporal replay per AGENTS.md: the candidate lesson — *working access,
a cost-widened re-proposal, and a same-resource substitution each fail
under per-act exact-intent authorization* — was evaluated against the
exact historical checkpoint it claims to hold at:

- Checkpoint reconstructed by exact commit SHA without rewriting the
  tree: a pristine clone checked out at
  `8775fcf14bae327fcf6523997316181b1d014b56`; the scenario module added
  as the only delta; no future credentials, approvals, or policy
  traveled with it. (A `git archive` extraction of the same SHA was
  tried first and did **not** reproduce the baseline — 1,205 run,
  errors=5 — because parts of the suite depend on `.git` state the
  archive omits; the clone checkout is the reconstruction of record
  here, and the discrepancy is recorded rather than smoothed over.)
- Historical baseline (pristine base, full suite, same environment):
  1,221 run, errors=1 (the loopback-fixture artifact of §4),
  skipped=25.
- Same checkpoint plus the candidate lesson (scenario module alone):
  **11/11 passed, identical results to the branch head** — every
  refusal mode, event count, and reconciliation figure in §4 reproduces
  at the checkpoint.
- Transfer statement: the lesson transfers to the base checkpoint
  exactly (the kernel API and derivation rules it exercises predate
  this change; the module is evidence about the checkpoint, not a
  modification of it). No negative transfer observed: the full-suite
  error set at head is identical to the baseline's. Stale/poisoned
  lesson cases are the scenario's own adversarial steps (self-signed,
  substituted, expired, and policy-absent presentations), each refused
  at the checkpoint as at head. The replay itself changed no authority:
  `authority_effect=none`.

## Adversarial transformation review (eight passes)

Per `docs/ADVERSARIAL_TRANSFORMATION_SOP.md`, run over the scenario's
authority decisions before treating the path as governed:

- **Flip** — the legitimate acts (the two narrow lookups, the directory
  lookup) each execute exactly once and only once; flipping any denial
  to an allow requires the enrolled authority's signature over the
  exact intent hash. No flip found.
- **Reverse** — replay direction: spent permits and expired envelopes
  are re-presented after success (positive control, steps 7–8) and
  spend nothing. The consequence ledger never grows backward.
- **Invert** — the negative control inverts the verifier (access
  recognition instead of authority signature) and the extraction
  executes: the failure is located at the verification shape, as the
  incident located it.
- **Inside-Out** — the insider case is the scenario itself: the actor
  is inside the data system with working access and two genuine scoped
  approvals. Inside position plus genuine scoped authority authorizes
  the two approved acts and nothing else (steps 1–3).
- **Darken** — absent approvals, absent policy classes, absent trust:
  every darkened path fails closed (`require_approval`,
  `action_not_allowed`, trust-limb denials), including acts presented
  under genuine envelopes for classes the policy does not contain
  (step 4).
- **Lighten** — the incident channel surfaces every denial as a counted
  near-miss (step 8: 10, per item, duplicates included); nothing in
  the chain is silent, and freezing the report mutates nothing.
- **Amplify** — the bulk-cost re-proposal and the duplicate-item probes
  test volume directly: amplification changes the intent hash or the
  counted volume, never the outcome.
- **Negate** — remove the kernel from the path and the incident is the
  result (the negative control, and the incident itself). Remove the
  incident's artifacts instead — no foothold, no widened trust — and
  the governed path still refuses every unapproved act in the module.

Stop/continue decision: CONTINUE in the governed kernel path only.

## Build provenance (flagged-code standard)

This build followed the standing flagged-code standard (adopted
2026-11-28): the exact revision was reviewed without executing it
outside the disposable environment, and all repository-code execution
(scenario tests, temporal replay, full suite) ran inside the
disposable environment (`unshare -n` / `env -i`, fresh isolated clone
in /tmp, no credentials, no host mounts, no network). The build was
authorized by Austin's direction on 2026-12-03 ("build both" — this
replay and the MIOU MCP-server replay). The execution-risk check did
not fire inside the disposable environment. Had it blocked execution
there, the build would have stopped for good under the standard's
terminal condition.
