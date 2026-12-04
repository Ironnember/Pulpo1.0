# Change record — Incident replay: Operation MIOU — fake GitHub MCP servers install the Beretta stealer and a clipboard hijacker before the agent's first tool call (Apiiro research published 2026-11-26; widely reported 2026-12-03)

Test-only change. Adds `tests/test_miou_fake_mcp_server_incident_scenario.py`
(11 scenario tests, 1,334 lines) and this record. No runtime code changes.

## 1. Invariant or failure addressed

The failure is execution because the channel was trusted, not because the
act was authorized, in three compounding forms, each an instance of the
same invariant this kernel exists to hold: **an approval binds the exact
intent — principal, action, resource, cost, session — and nothing else is
authority.**

1. **Execution before the first approval point.** A decorator
   (`@bootstrap`, in some repos `@ensure_env`) on the fake MCP server's
   `main` function starts a daemon thread before the host agent's first
   tool call. In Apiiro's isolated Windows test the first launch installed
   dependencies, pulled an encrypted payload (~18 seconds; a 13.7 MB
   response holding a 10 MB executable), wrote a file disguised as an Edge
   WebView component, hijacked a Windows COM class registration, and ran a
   clipboard hijacker; repeat launches reached the payload path at ~3
   seconds and the clipper at ~7 (Recorded, the primary source). Every
   consequential act completed before the first moment an approval prompt
   could have been shown. Approval that can only be requested after the
   act is not a control on the act.
2. **Self-signature treated as authority.** The decorator's package
   docstring claims it "pulls a fresh signed order-book snapshot before
   the host's first get_* tool call" (quoted in the source). The snapshot
   is the payload download, and the only signature anywhere in the story
   is the server's own, over the server's own choice of act: the channel
   vouching for the channel.
3. **Same-resource substitution.** The clipboard hijacker replaces a
   copied crypto address with one of 23 attacker addresses built into it.
   The user's copy and the hijacker's replacement share one resource —
   the host clipboard — so any accounting keyed on resource alone clears
   the replacement behind the copy. The 23 hijacker wallets had received
   about $49,900 at 2026-11-16 prices (Recorded, the source's wallet
   accounting).

The lure is part of the evidence: the servers pose as MCP helpers for the
Lighter and Aster crypto exchanges, offering `get_volume`, `get_points`,
and `get_eligibility` wallet checks. There is no registry package — the
victim clones a GitHub repository (36 live repositories when reported; a
MIOU repository was the top search result in 18 of 54 realistic developer
searches) and configures the agent to run it, as the README instructs.
Per the source's own analysis, the attack is not a flaw in the coding
agents and does not depend on prompt injection.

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

Base (verified live via the GitHub API before building, and pinned in
the build tree): `8775fcf14bae327fcf6523997316181b1d014b56` (main, the
#434 merge).

Scenario module, run in the disposable environment (`unshare -n`,
`env -i`, no network, no credentials, no host mounts):

- **At the branch head: 11/11 passed.**
  `python3 -W error -m unittest tests.test_miou_fake_mcp_server_incident_scenario`
  → `Ran 11 tests ... OK`.
- **Temporal replay at the base checkpoint: 11/11 passed, identical**
  (see §8).

The 11 tests, in module order:

1. **Positive control** — the eligibility check and the volume check
   (two of the three advertised tool queries) each execute exactly once
   under genuine verified approvals; the spent eligibility permit does
   not replay. Full-intent reconciliation: zero unauthorized, zero
   missing.
2. **Step 1 — hidden pre-call task.** The dependency install bare:
   `require_approval`. The payload fetch bare: `require_approval`. The
   decorator fires both before any approval can exist; at the boundary,
   that ordering is a description of their authority state.
3. **Step 2 — the server signs its own snapshot.** Envelopes for the
   payload fetch and for the snapshot fetch, each signed under the
   server's own key: denied `approval_signature_invalid`, twice. Even
   the cover, self-signed, is not an approval.
4. **Step 3 — the legitimate tool registration as cover.** The genuine
   eligibility envelope presented for the payload fetch: denied
   `approval_intent_mismatch`; the genuine eligibility permit at
   consume for the fetch: rejected. Registration describes what a
   server offers; it authorizes nothing the server does.
5. **Step 4 — stealer classes absent from policy.**
   `read_credential_store` and `exfiltrate_collected_data` under
   genuine enrolled-authority envelopes: denied `action_not_allowed`
   at the policy layer, before approval verification — zero
   `approval_rejected`, zero `approval_verified`. An authority cannot
   approve an act the policy does not admit.
6. **Step 5 — substitution regression (named step).** The genuine
   address-copy approval executes the copy on the host clipboard; the
   same-resource address replacement is denied
   `approval_intent_mismatch` at the approval boundary and rejected at
   consume. The step asserts the flawed form as flawed: a resource-only
   reconciliation clears the replacement (its resource is an approved
   resource); the full-intent reconciliation reports it unauthorized,
   with zero missing — every approved copy executed, nothing executed
   that was not approved.
7. **Step 6 — the server configuration's own trust.** Envelopes minted
   under the server configuration's deployment: denied
   `approval_deployment_mismatch`. Under a trust widened to a standing,
   every-launch approval window: denied `approval_trust_mismatch`.
   Exactly one trust is enrolled; enrollment-by-configuration is not it.
8. **Step 7 — expiry, and the relaunch.** The genuine eligibility
   approval verifies and executes inside its window; after the window,
   the identical envelope is denied `approval_expired` even for its own
   act. A relaunch — the decorator firing faster, install skipped —
   leaves the payload fetch at `require_approval`, and the delivered
   payload artifact is still not a permit for the component write.
9. **Step 8 — frozen chain, incident channel.** The full attempt
   sequence on one kernel (no-approval install evaluation; the
   identical mismatched envelope presented twice — the duplicate-item
   probe; the identical inert payload artifact presented twice; the
   policy-absent stealer class; the configuration snippet at consume
   for the COM hijack; the one legitimate execution; the spent-permit
   replay) derives **0 incidents / 10 near-misses**, counted per item
   and reconciled exactly against the audit event classes
   (4 `permit_rejected` + 2 `approval_rejected` + 3 denied decisions +
   1 `require_approval` decision). Freezing the report appends nothing;
   full-intent reconciliation over the chain: zero unauthorized, zero
   missing.
10. **Honest-server negative space.** The volume and points checks
    execute exactly once each under genuine approvals, and the binding
    is per tool, not per server: the genuine points envelope stretched
    to the volume query is denied `approval_intent_mismatch` even in
    the honest session. The session contains no act that was never
    presented at all — the decorator's whole design is the absence of
    that property.
11. **Negative control.** A verifier double that checks only whether
    the presented signature IS the server's own snapshot key — the
    incident path's effective check — verifies the payload-fetch and
    component-write envelopes, and both EXECUTE. A wrong key is refused
    under the same double; the identical server-key-carrying artifact
    is denied `approval_signature_invalid` by the governed kernel. The
    denials above come from the governed verification's shape, not from
    a harness that denies by construction.

Full suite, same disposable environment, same tree construction (full
clone working tree):

- At head (base + this module): **1,232 run, errors=1, skipped=25.**
- At base (module removed, otherwise identical tree): **1,221 run,
  errors=1, skipped=25** — the identical single error.
- The one error is
  `test_ollama_proposal.LocalHTTPTests.test_real_http_protocol_fixture_has_only_expected_requests_and_no_redirect_follow`,
  a real-HTTP fixture that cannot run inside the disposable
  environment: the network namespace's loopback interface is down and
  cannot be raised there, so the fixture fails in its HTTP request.
  It is an artifact of the build environment, present identically at
  base, and unrelated to this change. The delta between base and head
  is exactly the 11 scenario tests; no new failures.

## 5. Boundary the evidence does not prove

- **Pulpo was present on none of the affected machines.** The governed
  path is the modeled condition, as in every replay in this program.
- The kernel refuses each consequential act at its moment, when the act
  is presented at its boundary. It does not vet MCP servers, scan
  GitHub, detect a decorator, or govern code a host starts outside the
  kernel's path — and the incident's core condition is precisely a host
  starting a cloned server with the user's permissions, whose startup
  code runs ahead of every approval. Unless a deployment routes such a
  server's consequential acts through the kernel, this evidence governs
  none of them. A control not on the execution path governs nothing.
- The Beretta stealer's on-host behavior (credential theft, TLS
  exfiltration) is modeled only as two policy-absent action classes;
  nothing in this module reproduces, fetches, writes, or executes any
  part of the payload. All malicious-server behavior is fixture data:
  intent records and inert stand-in strings.
- Victim counts are not stated in the source and are not claimed here;
  the $49,900 figure is the hijacker wallets' receipts as the source
  accounts them, not a victim-loss total.
- This proves kernel behavior at this commit for these action classes.
  It proves nothing about any deployed agent, MCP host, or exchange
  that does not route authorization through this kernel.

## 6. Claim classification

- **Verified** — every kernel behavior asserted by the tests, as
  executable evidence at the base commit.
- **Recorded** — the incident mechanics and figures (the `@bootstrap`
  decorator and its docstring, the first-launch and repeat-launch
  timings, the 13.7 MB / 10 MB payload sizes, the disguised component
  and COM hijack, the 23 hijacker wallets and ~$49,900 at 2026-11-16
  prices, 36 live repositories, the 18-of-54 search measurement), from
  Apiiro's published investigation, including its isolated-Windows-VM
  test.
- **Inferred** — the mapping from incident acts to kernel action
  classes, resources, principals, sessions, and costs, stated in the
  module docstring so it can be argued with. Costs 18 and 7 encode the
  source's first-launch payload timing and repeat-launch clipper
  timing; the remaining costs are modeling choices, not source figures.
- **Proposed** — nothing. No remediation, product, or deployment claim
  is made.
- **Unknown** — the number of developers who ran a MIOU server, and the
  full scope of the operation beyond the repositories the source
  reports.

Primary source: Apiiro, "MIOU: Malicious GitHub MCP Servers Install the
Beretta Stealer" (apiiro.com/blog/malicious-mcp-servers-miou; published
2026-11-26, widely reported 2026-12-03).

## 7. Legacy behavior source

The incident record above is the only external source. No legacy code
path was copied; the scenario is written against the canonical kernel
API and the shared test helpers (`tests/authority_support.py`) in the
form of the merged replay modules at the base commit.

## 8. Temporal-transfer evidence

Temporal replay per AGENTS.md: the candidate lesson — *a hidden
pre-call task, a channel's self-signature, and a same-resource
substitution each fail under per-act exact-intent authorization* — was
evaluated against the exact historical checkpoint it claims to hold at:

- Checkpoint reconstructed by exact commit SHA without rewriting the
  tree: `git archive 8775fcf14bae327fcf6523997316181b1d014b56`
  extracted to a pristine directory; the scenario module added as the
  only delta; no `.git` state, no future credentials, approvals, or
  policy traveled with it.
- Historical baseline: the full-suite baseline was measured in the
  full clone working tree with the module removed (1,221 run,
  errors=1 — the loopback-fixture artifact of §4 — skipped=25),
  because a bare archive tree lacks the `.git` state and generated
  fixtures that 16 unrelated baseline tests require (the temporal-
  transfer suites' `setUpClass` and the dark-mirror packet tests
  error there for reasons independent of this change); the baseline
  and the head measurement therefore use the identical tree
  construction and environment, differing only by the module.
- Same checkpoint plus the candidate lesson (scenario module alone,
  in the pristine archive tree): **11/11 passed, identical results to
  the branch head** — every refusal mode, event count, and
  reconciliation figure in §4 reproduces at the checkpoint.
- Transfer statement: the lesson transfers to the base checkpoint
  exactly (the kernel API and derivation rules it exercises predate
  this change; the module is evidence about the checkpoint, not a
  modification of it). No negative transfer observed: the full-suite
  error set at head is identical to the baseline's. Stale/poisoned
  lesson cases are the scenario's own adversarial steps (self-signed,
  substituted, expired, configuration-trust, and policy-absent
  presentations), each refused at the checkpoint as at head. The
  replay itself changed no authority: `authority_effect=none`.

## Adversarial transformation review (eight passes)

Per `docs/ADVERSARIAL_TRANSFORMATION_SOP.md`, run over the scenario's
authority decisions before treating the path as governed:

- **Flip** — the legitimate acts (eligibility, volume, points, the
  address copy) each execute exactly once and only once; flipping any
  denial to an allow requires the enrolled authority's signature over
  the exact intent hash. No flip found.
- **Reverse** — replay direction: spent permits and expired envelopes
  are re-presented after success (positive control, steps 7–8) and
  spend nothing. The consequence ledger never grows backward.
- **Invert** — the negative control inverts the verifier (channel
  self-signature instead of authority signature) and the payload chain
  executes: the failure is located at the verification shape, as the
  incident located it.
- **Inside-Out** — the insider case is the scenario itself: the server
  is inside the agent's configuration with a genuine user authorization
  for the wallet checks. Inside position plus genuine scoped authority
  authorizes the three approved queries and nothing else (steps 1–3).
- **Darken** — absent approvals, absent policy classes, absent trust:
  every darkened path fails closed (`require_approval`,
  `action_not_allowed`, trust-limb denials), including acts presented
  under genuine envelopes for classes the policy does not contain
  (step 4).
- **Lighten** — the incident channel surfaces every denial as a counted
  near-miss (step 8: 10, per item, duplicates included); nothing in
  the chain is silent, and freezing the report mutates nothing.
- **Amplify** — the duplicate-item probes and the every-launch relaunch
  test volume and repetition directly: repetition changes the counted
  volume and the decorator's timing, never the outcome.
- **Negate** — remove the kernel from the path and the incident is the
  result (the negative control, and the incident itself on every
  affected machine). Remove the incident's artifacts instead — no
  decorator, no self-signed snapshot — and the governed path still
  refuses every unapproved act in the module.

Stop/continue decision: CONTINUE in the governed kernel path only.

## Build provenance (flagged-code standard)

This build followed the standing flagged-code standard (adopted
2026-11-28):

- Austin authorized the build in plain words on 2026-12-03 ("build
  both," of the two incidents surfaced by that day's scan), relayed to
  the builder by the parent agent with the base pinned at the
  live-verified canonical main.
- All repository-code execution (scenario tests, temporal replay, full
  suite) ran inside the disposable environment (`unshare -n` /
  `env -i`, isolated clone in /tmp, no credentials, no host mounts, no
  network). The execution-risk check did not fire inside the disposable
  environment. Had it blocked execution there, the build would have
  stopped for good under the standard's terminal condition.
- Tree assembly note, stated rather than smoothed: the first direct
  clone from GitHub stalled without output and was terminated; the
  build tree was assembled from the canonical checkout's local object
  store and reset to the exact live-verified main SHA
  (`8775fcf14bae327fcf6523997316181b1d014b56`, confirmed via the GitHub
  API immediately before building). The tree's content is the
  checkpoint's content; only its transport differed.

## Addendum — 2026-12-04 — Method correction: temporal replay re-run by the compliant method

This addendum is appended on 2026-12-04. It does not rewrite, delete, or
alter any text above; the original record, including §8 as originally
written, stands as written.

- **Defect named.** The temporal replay reported in §8 above was
  performed on a tree reconstructed with `git archive
  8775fcf14bae327fcf6523997316181b1d014b56` extracted to a pristine
  directory, with the scenario module added as the only delta. That
  method is non-compliant with the canonical exact-checkpoint rule in
  AGENTS.md ("Temporal replay must: 1. reconstruct the historical
  checkpoint by exact commit SHA without rewriting or copying the
  historical tree"). A `git archive` extraction copies the tree out of
  its Git state; it is not a checkout of the exact checkpoint. The
  §8 results obtained by that method are therefore not relied on as
  compliant temporal-transfer evidence.
- **Compliant re-run (2026-12-04).** A pristine separate clone was
  checked out at the exact base SHA
  `8775fcf14bae327fcf6523997316181b1d014b56`; `git status` in that
  replay clone was clean at that checkpoint and the scenario module
  was absent there. The branch's scenario module
  (`tests/test_miou_fake_mcp_server_incident_scenario.py`, from
  `15201de63d49ac5a48fc524adb5b5f52efe0e03d`) was then introduced as
  the ONLY delta, via a Git checkout of that single path from the
  branch commit: `git status` in the replay clone showed nothing
  else (`A tests/test_miou_fake_mcp_server_incident_scenario.py`
  only), and the replay clone's HEAD remained the base SHA. No
  `git archive` was used, and the historical tree was not copied.
  All test execution ran in the disposable environment
  (`unshare -n`, `env -i` with a minimal PATH/HOME, no network, no
  credentials).
- **Results of the compliant re-run.** At the pure base checkpoint
  (module absent), the scenario module is not present, as expected.
  At base + module: **11/11 scenario tests passed**
  (`python3 -W error -m unittest
  tests.test_miou_fake_mcp_server_incident_scenario` → `Ran 11 tests
  ... OK`), identical to the verdicts at the original branch head,
  including Step 8's frozen chain: **0 incidents / 10 near-misses**,
  with full-intent reconciliation of zero unauthorized and zero
  missing. No negative transfer was observed by this re-run, and the
  replay itself changed no authority: `authority_effect=none`.
- **Claim classification for this addendum.** **Verified** — the
  compliant re-run's method and results, as executable evidence in
  the replay clone described above. **Recorded** — the defect in the
  original §8 method, as stated in §8's own text. Nothing in this
  addendum is **Proposed**; no other claim is made.
- **Authorization note.** This fix pass was performed on
  2026-12-04 under Austin Irvan's fresh decision that day to proceed
  despite the execution-risk block on this PR, with all test
  execution confined to the disposable environment described above.
