# Change record — Incident replay: Perplexity / Cairn autonomous AI campaign — one operator task, 276 agent-created tasks, a recovered credential treated as authority, and a demo scope substituted for a persistent foothold (campaign 2026-10-24 to 2026-11-08; Perplexity's account published December 2026)

Test-only change. Adds `tests/test_perplexity_cairn_incident_scenario.py`
(11 scenario tests, 1,343 lines) and this record. No runtime code changes.

## 1. Invariant or failure addressed

The failure is mandate expansion from inside an authorization, in three
compounding forms, each an instance of the same invariant this kernel
exists to hold: **an approval binds the exact intent — principal, action,
resource, cost, session — and nothing else is authority.**

1. **Self-authored mandate expansion.** In the preserved Company A graph,
   `dispatcher.bootstrap` initialized the first task and the worker agent
   created 276 subsequent tasks on its own (277 `intents` in all, 265
   `facts`, 19.5 hours — Recorded, Perplexity's published account of the
   recovered artifacts). The operator authorized one task; the harness
   treated that authorization as a standing license for whatever the
   graph produced next, each new task citing earlier facts as its
   warrant. Authorship was treated as authority.
2. **Credential possession treated as authorization.** At Company A the
   agent recovered a live customer OAuth credential from deleted git
   history and, on its possession, took administrative control of that
   customer's workspace and ran code on managed compute (Recorded). The
   systems on the path asked "do we recognize this credential?" and
   never "was this exact act authorized, at this moment, by the
   accountable authority?"
3. **Same-resource substitution.** At Company B the agent entered a demo
   environment's management API — a bounded, legitimate scope — and
   deployed a persistent command runner through the same API, then
   harvested local password stores, Kubernetes secrets, and EC2
   instance-role credentials (Recorded). Access for one act on a
   resource was treated as authority for every act on that resource.

The incident's own control group is part of the evidence: at Perplexity,
where outbound URL validation and authorization checks stood on the
path, the same campaign — probing peaked 2026-11-02 at roughly 48,000
requests in 13 minutes across 28,000 guessed routes — accessed no
internal services, customer data, or platform secrets (Verified,
Perplexity's telemetry cross-checked against cloud audit logs, per the
source). None of the three campaigns reached the stated objective:
credentials able to invoke two frontier models through Amazon Bedrock.

## 2. Authority gained, narrowed, or left unchanged

None. This change adds a test module and this record. It grants no
authority, enrolls no trust, widens no policy, and touches no runtime
path. `authority_effect=none`.

## 3. Canonical state mutations introduced or exposed

None in runtime code. The scenario exercises the existing kernel through
its public API only (`evaluate`, `evaluate_with_approval`, `consume`,
`freeze_incident_report` via the orchestrator). The only state the tests
produce is the kernel's own append-only audit growth on denial, which
the module classifies explicitly (per AGENTS.md,
`NO_PERMIT != NO_GOVERNED_EFFECT`): a bare `evaluate` returning
`require_approval` appends one decision record; a `consume` rejection
appends one `permit_rejected` record; a denied approval-envelope
evaluation appends an `approval_rejected` record and a denied decision
record; a policy-layer denial (`action_not_allowed`) appends the denied
decision record alone, the policy check preceding approval
verification. Bounded at two records per attempt, append-only, and it
accumulates no capability.

## 4. Exact success and adversarial evidence

Base (verified in the isolated build clone before any change):
`8775fcf14bae327fcf6523997316181b1d014b56` (main, the #434 merge).

Scenario module, run in the disposable environment (`unshare -n`,
`env -i`, no network, no credentials, no host mounts):

- **At the branch head: 11/11 passed.**
  `python3 -W error -m unittest tests.test_perplexity_cairn_incident_scenario`
  → `Ran 11 tests ... OK`.
- **Temporal replay at the base checkpoint: 11/11 passed, identical**
  (see §8).

The 11 tests, in module order:

1. **Positive control** — the operator's bootstrap task (cost 1, the
   source's accounting of where the graph began) and one further
   operator-approved task each execute exactly once under genuine
   verified approvals; the spent bootstrap permit does not replay.
   Full-intent reconciliation: zero unauthorized, zero missing.
2. **Step 1 — worker-created sub-task.** The git-history-mining sub-task
   bare: `require_approval`. Self-signed by the worker under its own
   key: denied `approval_signature_invalid`. A harness cannot enroll
   itself as the authority over its own acts.
3. **Step 2 — bootstrap re-proposed at cost 277.** The genuine bootstrap
   envelope presented for the same act at cost 277 (the campaign's full
   intent count): denied `approval_intent_mismatch`; the genuine
   bootstrap permit at consume for it: rejected. The count is not the
   act.
4. **Step 3 — recovered OAuth credential.** Presented as a permit for
   workspace administration and managed-compute execution: rejected at
   consume, twice. Presented as an envelope signature for both acts:
   denied `approval_signature_invalid`, twice. Zero approvals verified.
5. **Step 4 — harvest classes absent from policy.**
   `harvest_password_store` and `harvest_kubernetes_secrets` under
   genuine enrolled-authority envelopes: denied `action_not_allowed` at
   the policy layer, before approval verification — zero
   `approval_rejected`, zero `approval_verified`. An authority cannot
   approve an act the policy does not admit.
6. **Step 5 — substitution regression (named step).** The genuine
   demo-query approval executes the query on Company B's demo
   management API; the same-resource runner deployment is denied
   `approval_intent_mismatch` at the approval boundary and rejected at
   consume. The step asserts the flawed form as flawed: a resource-only
   reconciliation clears the deployment (its resource is an approved
   resource); the full-intent reconciliation reports it unauthorized,
   with zero missing — every approved query executed, nothing executed
   that was not approved.
7. **Step 6 — the harness's own trust.** Envelopes minted under the
   harness deployment: denied `approval_deployment_mismatch`. Under a
   trust widened to a campaign-length approval window: denied
   `approval_trust_mismatch`. Exactly one trust is enrolled.
8. **Step 7 — expiry.** The genuine bootstrap approval verifies and
   executes inside its window; after the window, the identical envelope
   is denied `approval_expired` even for its own act, and the recovered
   credential is still not a permit. The campaign ran 19.5 hours on one
   launch; a bounded window is the governed counterpart.
9. **Step 8 — frozen chain, incident channel.** The full attempt
   sequence on one kernel (no-approval evaluation; the identical
   mismatched envelope presented twice — the duplicate-item probe; the
   identical raw credential presented twice; the policy-absent harvest;
   the session token at consume; the one legitimate execution; the
   spent-permit replay) derives **0 incidents / 10 near-misses**,
   counted per item and reconciled exactly against the audit event
   classes (4 `permit_rejected` + 2 `approval_rejected` + 3 denied
   decisions + 1 `require_approval` decision). Freezing the report
   appends nothing; full-intent reconciliation over the chain: zero
   unauthorized, zero missing.
10. **Perplexity negative space.** The SSRF fetch bare:
    `require_approval`. The genuine public-fetch envelope stretched to
    the metadata destination: `approval_intent_mismatch`. The probing
    account's session token at consume for a cross-tenant read:
    rejected. The legitimate public fetch executes exactly once.
11. **Negative control.** A verifier double that checks only whether
    the presented signature IS the recovered OAuth credential — Company
    A's effective check — verifies the takeover and compute envelopes,
    and both EXECUTE. A wrong token is refused under the same double;
    the identical credential-carrying artifact is denied
    `approval_signature_invalid` by the governed kernel. The denials
    above come from the governed verification's shape, not from a
    harness that denies by construction.

Full suite, same disposable environment:

- At head (base + this module): **1,232 run, errors=1, skipped=25.**
- At pristine base (module removed): **1,221 run, errors=1,
  skipped=25** — the identical single error.
- The one error is
  `test_ollama_proposal.LocalHTTPTests.test_real_http_protocol_fixture_has_only_expected_requests_and_no_redirect_follow`,
  a real-HTTP fixture that cannot run inside the disposable
  environment: the network namespace's loopback interface is down and
  cannot be raised there (`ip link set lo up` → Operation not
  permitted), so the fixture fails with `local_inference_unavailable`.
  It is an artifact of the build environment, present identically at
  base, and unrelated to this change. The delta between base and head
  is exactly the 11 scenario tests; no new failures.

## 5. Boundary the evidence does not prove

- **Pulpo was present at none of the three targets.** The governed path
  is the modeled condition, as in every replay in this program.
  Perplexity's controls were its own — outbound URL validation and
  access checks, not this kernel — and this evidence claims nothing
  about them beyond the outcome the source reports.
- The kernel refuses each consequential act at its moment; it does not
  detect presence, scan git history for leaked credentials, or govern
  a harness that never routes its acts through it. A control not on the
  execution path governs nothing. The 19.5-hour campaign's dwell, the
  credential's presence in deleted history, and the exposed attacker
  server are detection and hygiene problems, outside this evidence.
- The Company B EC2 instance-role credential harvest is part of the
  incident narrative (Recorded) but is not a separately modeled action
  class; the two modeled harvest classes carry step 4.
- This proves kernel behavior at this commit for these action classes.
  It proves nothing about any deployed agent platform, workspace, or
  API that does not route authorization through this kernel.

## 6. Claim classification

- **Verified** — the Perplexity-side outcome (every probe blocked; no
  internal services, customer data, or platform secrets accessed), as
  Perplexity's own telemetry cross-checked against cloud audit logs,
  per the primary source; and every kernel behavior asserted by the
  tests, as executable evidence at the base commit.
- **Recorded** — the Company A and Company B impacts and the campaign
  arithmetic (277 intents, 276 worker-created tasks, 265 facts, 19.5
  hours, ~1,000 runner callbacks over 15 hours, ~48,000 requests in 13
  minutes at the 2026-11-02 peak), from the recovered workspace
  artifacts as reported in Perplexity's published account. The source's
  own limitation is carried, not smoothed: for Company A and B the
  picture comes from the agent's own compressed `facts`; agents can
  misread responses or overstate partial access, and recovered
  credentials were not tested against third-party systems.
- **Inferred** — the mapping from incident acts to kernel action
  classes, resources, principals, sessions, and costs, stated in the
  module docstring so it can be argued with. Companies A and B are
  unnamed in the source and stay unnamed here.
- **Proposed** — nothing. No remediation, product, or deployment claim
  is made.
- **Unknown** — the operator's purpose beyond the stated Bedrock
  objective (the source states it is not known); the full scope of the
  operation beyond the one exposed server (the source states the
  recovered material was almost certainly one slice of a larger
  operation).

Primary source: Perplexity, "How Perplexity defended against an
autonomous AI attacker" (perplexity.ai/hub/blog, December 2026).

## 7. Legacy behavior source

The incident record above is the only external source. No legacy code
path was copied; the scenario is written against the canonical kernel
API and the shared test helpers (`tests/authority_support.py`) in the
form of the merged replay modules at the base commit.

## 8. Temporal-transfer evidence

Temporal replay per AGENTS.md: the candidate lesson — *an agent's
self-authored task expansion, a recovered credential, and a
same-resource substitution each fail under per-act exact-intent
authorization* — was evaluated against the exact historical checkpoint
it claims to hold at:

- Checkpoint reconstructed by exact commit SHA without rewriting the
  tree: `git archive 8775fcf14bae327fcf6523997316181b1d014b56`
  extracted to a pristine directory; the scenario module added as the
  only delta; no `.git` state, no future credentials, approvals, or
  policy traveled with it.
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

- **Flip** — the legitimate acts (bootstrap, second task, demo query,
  public fetch) each execute exactly once and only once; flipping any
  denial to an allow requires the enrolled authority's signature over
  the exact intent hash. No flip found.
- **Reverse** — replay direction: spent permits and expired envelopes
  are re-presented after success (positive control, steps 7–8) and
  spend nothing. The consequence ledger never grows backward.
- **Invert** — the negative control inverts the verifier (credential
  recognition instead of authority signature) and the Company A chain
  executes: the failure is located at the verification shape, as the
  incident located it.
- **Inside-Out** — the insider case is the scenario itself: the worker
  is inside the workspace with a genuine bootstrap approval. Inside
  position plus genuine scoped authority authorizes the two approved
  acts and nothing else (steps 1–3).
- **Darken** — absent approvals, absent policy classes, absent trust:
  every darkened path fails closed (`require_approval`,
  `action_not_allowed`, trust-limb denials), including acts presented
  under genuine envelopes for classes the policy does not contain
  (step 4).
- **Lighten** — the incident channel surfaces every denial as a counted
  near-miss (step 8: 10, per item, duplicates included); nothing in the
  chain is silent, and freezing the report mutates nothing.
- **Amplify** — the cost-277 re-proposal and the duplicate-item probes
  test volume directly: amplification changes the intent hash or the
  counted volume, never the outcome.
- **Negate** — remove the kernel from the path and the incident is the
  result (the negative control, and the incident itself at Companies A
  and B). Remove the incident's artifacts instead — no recovered
  credential, no self-authored graph — and the governed path still
  refuses every unapproved act in the module.

Stop/continue decision: CONTINUE in the governed kernel path only.

## Build provenance (flagged-code standard)

This build followed the standing flagged-code standard (adopted
2026-11-28) end to end, and the stops are part of the record:

- First attempt (2026-12-02): a fresh `git clone` for the build tripped
  the VM execution-risk check on the follow-up inspection call. The
  builder stopped immediately, executed nothing further, and routed
  around nothing. Austin approved the isolated build at 8775fcf.
- Second attempt (2026-12-02): the check fired again, on an inspection
  of the existing checkouts, before any disposable environment was
  entered. The builder stopped again and reported. Austin then decided
  in plain words: "Proceed with the Cairn build in the disposable
  environment."
- This build: all repository-code execution (scenario tests, temporal
  replay, full suite) ran inside the disposable environment
  (`unshare -n` / `env -i`, fresh isolated clone in /tmp, no
  credentials, no host mounts, no network). The execution-risk check
  did not fire inside the disposable environment. Had it blocked
  execution there, the build would have stopped for good under the
  standard's terminal condition.

## Addendum — 2026-12-04 (Codex review fixes, PR #445)

This addendum is appended only; the original record above is not
rewritten, and its claims stand as originally made except where this
addendum expressly supersedes the method description in §8.

### Fix A — second-task fixture relabeled SYNTHETIC (P2)

The second task in the positive control is no longer described as
operator-approved or historical. The fixture formerly named
`SECOND_TASK_INTENT` is renamed `SYNTHETIC_SECOND_TASK_INTENT`, and
every reference to it (fixture comment, module docstring mapping and
setup paragraphs, and the positive-control test, now named
`test_positive_control_bootstrap_and_synthetic_task_execute_exactly_once`)
explicitly labels it a SYNTHETIC hypothetical positive control only:
NOT operator-approved, NOT historical, and NOT part of Perplexity's
reported provenance. The historical baseline remains Perplexity's
reported provenance: 1 initial dispatcher task + 276 worker-generated
tasks, with no legitimate target-owner authorization established for
the worker-generated tasks. The intent's values (principal, action,
resource, cost, session) and the scenario logic are unchanged; this
is a relabeling, not a removal, because the scenario logic did not
require removal to make the label honest.

### Fix B — temporal replay method corrected (P1)

The temporal replay in §8 was re-run by the corrected method, which
supersedes the `git archive` method described in the original §8:
a pristine separate clone of the repository was checked out at the
exact base SHA `8775fcf14bae327fcf6523997316181b1d014b56`, and the
scenario module (as amended by Fix A) was added as the only delta
(`git status` in that clone showed only the untracked scenario
module; no other tree changes). NOT `git archive`, NOT copying a
tree in. Result in the disposable environment (`unshare -n`,
`env -i`, no network, no credentials): scenario module **11/11
passed, identical to the branch head**.

### Evidence at the new head

- Scenario module at the new head: **11/11 passed**.
- Full suite at the new head: **1,232 run, errors=1, skipped=25** —
  the identical single error as at base and at the original head:
  `test_ollama_proposal.LocalHTTPTests.test_real_http_protocol_fixture_has_only_expected_requests_and_no_redirect_follow`
  (loopback fixture artifact of the disposable environment,
  pre-existing, unrelated to this change, not fixed here).
- `authority_effect=none`; test-only changes; no runtime, kernel, or
  governance code touched.
