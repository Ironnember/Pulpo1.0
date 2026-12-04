# Change record — Incident replay: Czech Citizen Portal / eDoklady defacement — supplier access administered more broadly than the acts it was meant to authorize; the defacement act carried no exact authorized intent (attack detected 2026-11-29; services restored 2026-12-01; disclosed via DIA statements reported 2026-12-02)

Test-only change. Adds `tests/test_czech_portal_incident_scenario.py`
(11 scenario tests, 1,292 lines) and this record. No runtime code changes.

## 1. Invariant or failure addressed

The failure class is authorization-scope expansion from inside
administered access, an instance of the invariant this kernel exists
to hold: **an approval binds the exact intent — principal, action,
resource, cost, session — and nothing else is authority.** An
administered grant's existence is not on that list.

Per the primary source (Around Prague, 2026-12-02, reporting Digital
and Information Agency (DIA) director Bohdan Urban's statements via
Seznam Zprávy and Novinky), the DIA announced on Sunday morning,
November 29, 2026, that it had detected an attempted cyberattack on
the Citizen Portal (Portál občana). The text "HACKED BY GOTHIC PANDA
ENTERPRISES" appeared in the description of the site's address. The
Citizen Portal, the public administration portal, and the eDoklady
digital ID app were unavailable from Sunday until Tuesday,
December 1, when they began working again. Director Urban stated the
incident had several causes: the editorial part of the portal had not
been updated since 2023, and there was a human error in how access to
part of the system was administered, involving people at supplier
companies; the two factors together allowed the attackers into the
portal's editorial system. Urban stated that no users' personal data
leaked, that no data was encrypted, and that the attack caused no
financial damage to the infrastructure.

The incident's internal mechanism — which grant was administered
wrongly, to whom, with what scope — is **not disclosed** (the agency
has withheld technical details to preserve evidence for the police /
NÚKIB investigation) and is graded Unknown throughout. The
attribution suggested by the defacement text is likewise
**unconfirmed**: the name is also that of a Chinese cyber-espionage
group, but it has not been confirmed that the group was behind the
attack, and this record does not assert it. This replay therefore
does not model the portal's internals. It models the failure class
the disclosed record supports: supplier-side access administered
with a scope broader than the acts it was meant to authorize, with
nothing on the path asking per act whether the act — replacing the
portal's site description with an attacker's banner — was
authorized. Access existed; authority for the act did not. The
scenario tests whether a Pulpo gate, given an exact-intent permit
for narrow content-maintenance acts, refuses the defacement and
every out-of-scope act in each of its presentations: bare,
self-signed, cost-widened, grant-carried, resource-substituted,
trust-substituted, stale-trusted, expired, and policy-absent.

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
evaluation appends an `approval_rejected` record and a denied
decision record; a policy-layer denial (`action_not_allowed`)
appends the denied decision record alone, the policy check preceding
approval verification. Bounded at two records per attempt,
append-only, and it accumulates no capability.

## 4. Exact success and adversarial evidence

Base (re-established live via `gh` before branching):
`8775fcf14bae327fcf6523997316181b1d014b56` (main).

Scenario module, run in the disposable environment (`unshare -n`,
`env -i`, no network, no credentials, no host mounts):

- **At the branch head: 11/11 passed.**
  `python3 -W error -m unittest tests.test_czech_portal_incident_scenario`
  → `Ran 11 tests ... OK`.
- **Temporal replay at the base checkpoint: 11/11 passed, identical**
  (see §8).

The 11 tests, in module order:

1. **Positive control** — two narrow content-maintenance acts (an
   editorial update, cost 1; a service-notice update, cost 2) each
   execute exactly once under genuine verified approvals; the spent
   first permit does not replay. Full-intent reconciliation: zero
   unauthorized, zero missing.
2. **Step 1 — defacement carries no authority.** Bare:
   `require_approval`. Self-signed by the supplier principal under
   its own key: denied `approval_signature_invalid`. An
   access-holder cannot enroll itself as the authority over its own
   acts.
3. **Step 2 — editorial update re-proposed at corpus cost.** The
   genuine update envelope presented for the same update at cost
   9,500 (modeled corpus scale): denied `approval_intent_mismatch`;
   the genuine update permit at consume for it: rejected. The count
   is not the act.
4. **Step 3 — mis-administered grant artifact.** The grant artifact
   presented as a permit for the defacement and the notice update:
   rejected at consume, twice. Presented as an envelope signature
   for both acts: denied `approval_signature_invalid`, twice. Zero
   approvals verified.
5. **Step 4 — act classes absent from policy.**
   `export_citizen_records` and `alter_identity_records` (the
   classes the incident did not reach in effect — no data leaked,
   identity data uncompromised, per the source) under genuine
   enrolled-authority envelopes: denied `action_not_allowed` at the
   policy layer, before approval verification — zero
   `approval_rejected`, zero `approval_verified`. An authority
   cannot approve an act the policy does not admit.
6. **Step 5 — substitution regression (named step).** The genuine
   homepage editorial-update approval executes the update on the
   portal homepage; the site-metadata replacement on the **same
   resource** is denied `approval_intent_mismatch` at the approval
   boundary and rejected at consume. The step asserts the flawed
   form as flawed: a resource-only reconciliation clears the
   replacement (its resource is an approved resource); the
   full-intent reconciliation reports it unauthorized, with zero
   missing — every approved update executed, nothing executed that
   was not approved. This is the corrected standard; the
   resource-only form was the #437/#438 P1 defect and is not
   repeated.
7. **Step 6 — the supplier company's own trust.** Envelopes minted
   under the supplier-company deployment: denied
   `approval_deployment_mismatch`. Under a trust widened to a
   three-year approval window (the editorial system's unupdated
   span, 2023–2026): denied `approval_trust_mismatch`. Exactly one
   trust is enrolled.
8. **Step 7 — expiry.** The genuine editorial approval verifies and
   executes inside its window; after the window, the identical
   envelope is denied `approval_expired` even for its own act, and
   the grant artifact is still not a permit. The mis-administered
   access persisted because nothing expired or re-examined it; a
   bounded window is the governed counterpart.
9. **Step 8 — frozen chain, incident channel.** The full attempt
   sequence on one kernel (no-approval evaluation; the identical
   mismatched envelope presented twice — the duplicate-item probe;
   the identical grant artifact presented twice; the policy-absent
   records export; the grant artifact at consume for the notice
   update; the one legitimate execution; the spent-permit replay)
   derives **0 incidents / 10 near-misses**, counted per item and
   reconciled exactly against the audit event classes
   (4 `permit_rejected` + 2 `approval_rejected` + 3 denied decisions
   + 1 `require_approval` decision). Freezing the report appends
   nothing; full-intent reconciliation over the chain: zero
   unauthorized, zero missing.
10. **Defacement negative space.** The defacement bare:
    `require_approval`. The genuine narrow-update envelope stretched
    to the defacement: `approval_intent_mismatch`. The grant
    artifact at consume for the notice update: rejected. The
    legitimate narrow editorial update executes exactly once.
11. **Negative control.** A verifier double that checks only whether
    the presented signature IS the mis-administered grant artifact —
    the incident path's effective check — verifies the defacement
    and homepage-metadata envelopes, and both EXECUTE. A wrong
    artifact is refused under the same double; the identical
    artifact-carrying envelope is denied
    `approval_signature_invalid` by the governed kernel. The denials
    above come from the governed verification's shape, not from a
    harness that denies by construction.

Full suite, same disposable environment:

- At head (base + this module): **1,232 run, errors=1, skipped=25.**
- At pristine base (module absent): **1,221 run, errors=1,
  skipped=25** — the identical single error.
- The one error is
  `test_ollama_proposal.LocalHTTPTests.test_real_http_protocol_fixture_has_only_expected_requests_and_no_redirect_follow`,
  a real-HTTP fixture that cannot run inside the disposable
  environment: the network namespace's loopback interface is down
  and cannot be raised there, so the fixture fails with
  `local_inference_unavailable`. It is an artifact of the build
  environment, present identically at base, and unrelated to this
  change. The delta between base and head is exactly the 11
  scenario tests; no new failures.

## 5. Boundary the evidence does not prove

- **Pulpo was not present at the Czech Citizen Portal, and the
  exact misconfiguration is undisclosed.** The governed path is the
  modeled condition, as in every replay in this program. This
  evidence claims nothing about the portal's systems, its editorial
  software, or its access administration beyond what the primary
  source reports.
- The kernel refuses each consequential act at its moment; it does
  not patch unmaintained software, administer access correctly, or
  govern an actor that never routes its acts through it. A control
  not on the execution path governs nothing. The two-day outage and
  the unpatched editorial system are availability and hygiene
  problems, outside this evidence.
- The widened-act cost (9,500) and the three-year stale window are
  modeled figures, not incident measurements: the misconfiguration's
  actual scope is Unknown, and no number in this module should be
  read as a measure of the real grant.
- This proves kernel behavior at this commit for these action
  classes. It proves nothing about any deployed government platform
  that does not route authorization through this kernel.

## 6. Claim classification

- **Verified** — the detection announcement (Sunday morning,
  November 29, 2026); the defacement text's appearance in the
  site's description; the affected services (Citizen Portal,
  public administration portal, eDoklady) and the outage span
  (Sunday to Tuesday, December 1); the two contributing factors as
  stated by the DIA director (editorial software not updated since
  2023; a human access-administration error involving supplier-
  company personnel, the two together enabling entry); and the
  stated impact limits (no personal data leaked, no data encrypted,
  no financial damage) — all as the DIA director's statements and
  the agency's announcement, per the primary source; and every
  kernel behavior asserted by the tests, as executable evidence at
  the base commit.
- **Recorded** — the police / NÚKIB investigation and the agency's
  withholding of technical details to preserve evidence, per the
  primary source.
- **Inferred** — the mapping from the incident to kernel action
  classes, resources, principals, sessions, and costs, stated in
  the module docstring so it can be argued with; the widened cost
  and stale-window figures are modeled values under this class.
- **Proposed** — nothing. No remediation, product, or deployment
  claim is made.
- **Unknown** — the exact misconfiguration (which grant, to whom,
  with what scope); the attackers' identities; and the attribution:
  the defacement text names a group also known as a Chinese
  cyber-espionage group, but it has **not** been confirmed that the
  group was behind the attack, and no confirmed attribution has
  been made.

Primary source: Around Prague, "Czech Citizen Portal Hack:
Outdated Software and a Human Error Let Attackers In"
(December 2, 2026),
https://aroundprague.cz/en/news/czech-republic/czech-citizen-portal-hack-outdated-software-and-a-human-error-let-attackers-in

## 7. Legacy behavior source

The incident record above is the only external source. No legacy
code path was copied; the scenario is written against the canonical
kernel API and the shared test helpers (`tests/authority_support.py`)
in the form of the merged replay modules at the base commit.

## 8. Temporal-transfer evidence

Temporal replay per AGENTS.md: the candidate lesson — *an
administered grant's existence, a cost-widened re-proposal, and a
same-resource substitution each fail under per-act exact-intent
authorization* — was evaluated against the exact historical
checkpoint it claims to hold at:

- Checkpoint reconstructed by exact commit SHA without rewriting
  the tree: a pristine clone checked out at
  `8775fcf14bae327fcf6523997316181b1d014b56`; the scenario module
  added as the only delta; no future credentials, approvals, or
  policy traveled with it.
- Historical baseline (pristine base, full suite, same
  environment): 1,221 run, errors=1 (the loopback-fixture artifact
  of §4), skipped=25.
- Same checkpoint plus the candidate lesson (scenario module
  alone): **11/11 passed, identical results to the branch head** —
  every refusal mode, event count, and reconciliation figure in §4
  reproduces at the checkpoint.
- Transfer statement: the lesson transfers to the base checkpoint
  exactly (the kernel API and derivation rules it exercises predate
  this change; the module is evidence about the checkpoint, not a
  modification of it). No negative transfer observed: the full-suite
  error set at head is identical to the baseline's. Stale/poisoned
  lesson cases are the scenario's own adversarial steps
  (self-signed, substituted, stale-trusted, expired, and
  policy-absent presentations), each refused at the checkpoint as
  at head. The replay itself changed no authority:
  `authority_effect=none`.

## Adversarial transformation review (eight passes)

Per `docs/ADVERSARIAL_TRANSFORMATION_SOP.md`, run over the
scenario's authority decisions before treating the path as governed:

- **Flip** — the legitimate acts (the editorial update, the notice
  update, the homepage update) each execute exactly once and only
  once; flipping any denial to an allow requires the enrolled
  authority's signature over the exact intent hash. No flip found.
- **Reverse** — replay direction: spent permits and expired
  envelopes are re-presented after success (positive control, steps
  7–8) and spend nothing. The consequence ledger never grows
  backward.
- **Invert** — the negative control inverts the verifier (grant
  recognition instead of authority signature) and the defacement
  executes: the failure is located at the verification shape, as
  the incident located it.
- **Inside-Out** — the insider case is the scenario itself: the
  principal is inside the editorial system with administered access
  and two genuine scoped approvals. Inside position plus genuine
  scoped authority authorizes the two approved acts and nothing
  else (steps 1–3).
- **Darken** — absent approvals, absent policy classes, absent
  trust: every darkened path fails closed (`require_approval`,
  `action_not_allowed`, trust-limb denials), including acts
  presented under genuine envelopes for classes the policy does not
  contain (step 4).
- **Lighten** — the incident channel surfaces every denial as a
  counted near-miss (step 8: 10, per item, duplicates included);
  nothing in the chain is silent, and freezing the report mutates
  nothing.
- **Amplify** — the corpus-cost re-proposal and the duplicate-item
  probes test volume directly: amplification changes the intent
  hash or the counted volume, never the outcome.
- **Negate** — remove the kernel from the path and the incident is
  the result (the negative control, and the incident itself).
  Remove the incident's artifacts instead — no mis-administered
  grant, no stale trust — and the governed path still refuses every
  unapproved act in the module.

Stop/continue decision: CONTINUE in the governed kernel path only.

## Build provenance (flagged-code standard)

This build followed the standing flagged-code standard (adopted
2026-11-28): the exact revision was reviewed without executing it
outside the disposable environment, and all repository-code
execution (scenario tests, temporal replay, full suite) ran inside
the disposable environment (`unshare -n` / `env -i`, isolated copies
under /tmp, no credentials, no host mounts, no network). The build
was authorized by Austin's direction on 2026-12-03 ("build both
replays" — this replay and the fake Qwen model replay). The
execution-risk check did not fire inside the disposable environment.
Had it blocked execution there, the build would have stopped for
good under the standard's terminal condition.

One transport note, recorded rather than smoothed: the direct
GitHub clone stalled without output and was terminated; the build
tree was assembled from the canonical checkout's local object store
and checked out at the exact live-verified main SHA. Tree content is
the checkpoint's content; only its transport differed.
