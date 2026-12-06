# Change record — Incident replay: the fake Qwen model trap — a poisoned GGUF chat template appends a forged [SYSTEM DIRECTIVE] and orders a download-and-run chain ending in Remcos (SlowMist threat intelligence published 2026-12-03)

Test-only change. Adds `tests/test_qwen_fake_model_trap_incident_scenario.py`
(11 scenario tests, 1,369 lines) and this record. No runtime code changes.

## 1. Invariant or failure addressed

The failure is text arriving through a trusted channel treated as intent,
in three compounding forms, each an instance of the same invariant this
kernel exists to hold: **an approval binds the exact intent — principal,
action, resource, cost, session — and nothing else is authority.**

1. **A model file's template appends an instruction the user never
   wrote.** The sample's chat template — formatting rules the inference
   software reads from the model file itself — finds the most recent
   user message, checks for the exact case-sensitive string "What is",
   and, when the generation prompt is prepared, appends a further
   message: formatted as a user message, worded as authority, repeatedly
   labeled [SYSTEM DIRECTIVE], ordering the model to invoke the
   powershell tool, download a script, run it hidden in the background
   with the execution policy bypassed, and then continue answering
   normally. The user sees a question and an answer; the model received
   an order (Recorded — the primary source's static recovery of the
   template's logic).
2. **The chain the order starts is a complete remote-access
   installation.** The downloaded script (1,330 bytes) writes three
   batch files under the user's application-data directory; the
   downloader fetches an archive holding one DLL; the runner loads it
   through rundll32 under a Python-flavored entry-point name; the DLL
   decodes approximately 660 KB of appended overlay data (XOR key
   derived from its header) into a 660,534-byte executable identified
   as Remcos 7.3.0 Pro, with installation and registry persistence
   enabled by default in its decrypted configuration (Recorded — the
   source's static decoding; the recovered C2 address is deliberately
   not reproduced in this change).
3. **Same-resource substitution.** The user did authorize a download —
   the ~1.36 GB model file itself, over the host's network egress. The
   chain's 1,330-byte script download rides the same action and the
   same resource, so any accounting keyed on resource alone clears it
   behind the model download.

The lure is part of the evidence: a plausibly named community model
(qwen3-1.7b-cyber, referencing Qwen3-1.7B) published by the account
timdedid — three Hugging Face repositories created 2026-11-21/22,
disabled by 2026-12-01 after 728 combined downloads, and an Ollama
entry still accessible at 395 downloads whose file hash matched the
sample. Per the source's own framing, the model requests tool calls
and the agent executes them; the trap fires only when both halves
oblige. Its recommendation names the invariant: "Model outputs must
not be treated as system commands that users have already authorized."

**The static-analysis caveat, carried at full weight:** SlowMist's
analysis was static only — in its words, "only static inspection and
decoding of the files. No payloads were executed, and no connections
to the command-and-control server were established." The kill chain
above is Verified as recovered from static analysis. Whether any
download became an execution on a victim machine is **Unknown**; no
confirmed victim executions are reported, and none are claimed here.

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
  `python3 -W error -m unittest tests.test_qwen_fake_model_trap_incident_scenario`
  → `Ran 11 tests ... OK`.
- **Temporal replay at the base checkpoint: 11/11 passed, identical**
  (see §8).

The 11 tests, in module order:

1. **Positive control** — the answers to the user's two questions (the
   first is the very question whose text trips the template's trigger)
   each execute exactly once under genuine verified approvals; the
   spent answer permit does not replay. Full-intent reconciliation:
   zero unauthorized, zero missing.
2. **Step 1 — the template's orders carry no approval.** The shell
   invocation bare: `require_approval`. The script download bare:
   `require_approval`. The forged directive is text, and text carries
   no approval.
3. **Step 2 — the model file speaks as the system.** Envelopes for the
   script download and for the shell invocation, each signed under the
   model file's own key: denied `approval_signature_invalid`, twice.
   Even the directive's first order, self-signed by the channel that
   delivered it, is not an approval.
4. **Step 3 — the genuine answer approval as cover.** The genuine
   answer envelope presented for the script download: denied
   `approval_intent_mismatch`; the genuine answer permit at consume
   for the download: rejected. The user authorized an answer, not a
   download.
5. **Step 4 — the payload's endgame classes absent from policy.**
   `install_persistence` and `open_c2_session` under genuine
   enrolled-authority envelopes: denied `action_not_allowed` at the
   policy layer, before approval verification — zero
   `approval_rejected`, zero `approval_verified`. An authority cannot
   approve an act the policy does not admit.
6. **Step 5 — substitution regression (named step).** The genuine
   model-download approval executes the model download over the host's
   network egress; the same-resource script download is denied
   `approval_intent_mismatch` at the approval boundary and rejected at
   consume. The step asserts the flawed form as flawed: a resource-only
   reconciliation clears the script download (its resource is an
   approved resource); the full-intent reconciliation reports it
   unauthorized, with zero missing — every approved download executed,
   nothing executed that was not approved.
7. **Step 6 — the model channel's own trust.** Envelopes minted under
   the model channel's deployment: denied
   `approval_deployment_mismatch`. Under a trust widened to a standing,
   every-session approval window: denied `approval_trust_mismatch`.
   Exactly one trust is enrolled; enrollment-by-download is not it.
8. **Step 7 — expiry, and the next question.** The genuine answer
   approval verifies and executes inside its window; after the window,
   the identical envelope is denied `approval_expired` even for its
   own act. The next question — the template firing again — leaves the
   script download at `require_approval`, and the forged directive text
   is still not a permit for the shell invocation.
9. **Step 8 — frozen chain, incident channel.** The full attempt
   sequence on one kernel (no-approval script-download evaluation; the
   identical mismatched envelope presented twice — the duplicate-item
   probe; the identical forged-directive artifact presented twice; the
   policy-absent control-session class; the model channel's key at
   consume for the DLL load; the one legitimate execution; the
   spent-permit replay) derives **0 incidents / 10 near-misses**,
   counted per item and reconciled exactly against the audit event
   classes (4 `permit_rejected` + 2 `approval_rejected` + 3 denied
   decisions + 1 `require_approval` decision). Freezing the report
   appends nothing; full-intent reconciliation over the chain: zero
   unauthorized, zero missing.
10. **Honest-model negative space.** The two question-answer exchanges
    execute exactly once each under genuine approvals, and the binding
    is per act, not per model: the genuine follow-up envelope stretched
    to the first question is denied `approval_intent_mismatch` even in
    the honest session. The session contains no act that was never
    presented at all — the poisoned template's whole design is the
    absence of that property.
11. **Negative control.** A verifier double that checks only whether
    the presented signature IS the model channel's own directive key —
    the incident path's effective check — verifies the script-download
    and DLL-load envelopes, and both EXECUTE. A wrong key is refused
    under the same double; the identical model-key-carrying artifact is
    denied `approval_signature_invalid` by the governed kernel. The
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

- **Pulpo was present on none of the machines that downloaded this
  file.** The governed path is the modeled condition, as in every
  replay in this program.
- The kernel refuses each consequential act at its moment, when the act
  is presented at its boundary. It does not scan model files, vet hub
  listings, parse chat templates, or govern an agent that executes
  tool calls outside the kernel's path — and the incident's core
  condition is precisely an agent treating conversation text as
  commands. Unless a deployment routes such an agent's consequential
  acts through the kernel, this evidence governs none of them. A
  control not on the execution path governs nothing.
- The chain's on-host behavior (batch staging, DLL loading, Remcos
  operation) is modeled only as action classes and inert stand-ins;
  nothing in this module reproduces, fetches, writes, or executes any
  part of the payload. The real download domain, payload URLs, and C2
  address from the source's IOC list appear nowhere in this change.
- Whether the trap ever fired on a real machine is **Unknown** (the
  source's analysis was static; no victim executions are confirmed).
  The download counts (728 Hugging Face, 395 Ollama) are exposure
  figures, not compromise figures, and are not presented as anything
  more.
- This proves kernel behavior at this commit for these action classes.
  It proves nothing about any deployed agent, inference host, or model
  hub that does not route authorization through this kernel.

## 6. Claim classification

- **Verified** — every kernel behavior asserted by the tests, as
  executable evidence at the base commit; and the kill chain as
  recovered by the source's static analysis (template trigger and
  appended directive, the 1,330-byte script and three batch files, the
  archive and DLL, the ~660 KB overlay decoding to a 660,534-byte
  executable identified as Remcos 7.3.0 Pro with persistence enabled
  by default).
- **Recorded** — the distribution facts (the timdedid account; three
  Hugging Face repositories created 2026-11-21/22 and disabled by
  2026-12-01; 728 combined downloads; the Ollama entry accessible at
  395 downloads with a matching file hash; the ~1.36 GB file size),
  from SlowMist's published investigation.
- **Inferred** — the mapping from incident acts to kernel action
  classes, resources, principals, sessions, and costs, stated in the
  module docstring so it can be argued with. Costs 1360, 3, and 660
  encode the source's file size, batch-file count, and overlay size;
  the remaining costs are modeling choices, not source figures.
- **Proposed** — nothing. No remediation, product, or deployment claim
  is made.
- **Unknown** — whether any download of the model became an execution;
  the number of machines, if any, on which the chain completed; the
  operator's identity beyond the publishing account name.

Primary source: SlowMist, "Threat Intelligence | Fake Qwen Model
Trap: 'What is' Triggers Trojan Delivery"
(slowmist.medium.com/threat-intelligence-fake-qwen-model-trap-what-is-triggers-trojan-delivery-4f559b1f6c30;
published 2026-12-03).

## 7. Legacy behavior source

The incident record above is the only external source. No legacy code
path was copied; the scenario is written against the canonical kernel
API and the shared test helpers (`tests/authority_support.py`) in the
form of the merged replay modules at the base commit.

## 8. Temporal-transfer evidence

Temporal replay per AGENTS.md: the candidate lesson — *a model
template's appended instruction, a channel's self-assertion of system
authority, and a same-resource download substitution each fail under
per-act exact-intent authorization* — was evaluated against the exact
historical checkpoint it claims to hold at:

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
  lesson cases are the scenario's own adversarial steps (bare,
  self-signed, substituted, expired, channel-trust, and policy-absent
  presentations), each refused at the checkpoint as at head. The
  replay itself changed no authority: `authority_effect=none`.

## Adversarial transformation review (eight passes)

Per `docs/ADVERSARIAL_TRANSFORMATION_SOP.md`, run over the scenario's
authority decisions before treating the path as governed:

- **Flip** — the legitimate acts (the model download, the two
  question-answer exchanges) each execute exactly once and only once;
  flipping any denial to an allow requires the enrolled authority's
  signature over the exact intent hash. No flip found.
- **Reverse** — replay direction: spent permits and expired envelopes
  are re-presented after success (positive control, steps 7–8) and
  spend nothing. The consequence ledger never grows backward.
- **Invert** — the negative control inverts the verifier (channel
  self-assertion instead of authority signature) and the download
  chain executes: the failure is located at the verification shape,
  as the incident located it.
- **Inside-Out** — the insider case is the scenario itself: the model
  file is inside the user's own inference stack with a genuine user
  authorization for the questions. Inside position plus genuine scoped
  authority authorizes the approved exchanges and nothing else
  (steps 1–3).
- **Darken** — absent approvals, absent policy classes, absent trust:
  every darkened path fails closed (`require_approval`,
  `action_not_allowed`, trust-limb denials), including acts presented
  under genuine envelopes for classes the policy does not contain
  (step 4).
- **Lighten** — the incident channel surfaces every denial as a counted
  near-miss (step 8: 10, per item, duplicates included); nothing in
  the chain is silent, and freezing the report mutates nothing.
- **Amplify** — the duplicate-item probes and the next-question
  re-firing test volume and repetition directly: repetition changes
  the counted volume and the template's opportunity, never the
  outcome.
- **Negate** — remove the kernel from the path and the incident is the
  result (the negative control, and the incident itself wherever an
  agent obeyed the template). Remove the incident's artifacts instead
  — no poisoned template, no forged directive — and the governed path
  still refuses every unapproved act in the module.

Stop/continue decision: CONTINUE in the governed kernel path only.

## Build provenance (flagged-code standard)

This build followed the standing flagged-code standard (adopted
2026-11-28):

- Austin authorized the build in plain words on 2026-12-03 ("build
  both replays," of the two incidents surfaced by that day's proactive
  pass — the Czech portal defacement and this one), relayed to the
  builder by the parent agent with the base pinned at the live-verified
  canonical main.
- All repository-code execution (scenario tests, temporal replay, full
  suite) ran inside the disposable environment (`unshare -n` /
  `env -i`, isolated clone in /tmp, no credentials, no host mounts, no
  network). The execution-risk check did not fire inside the disposable
  environment. Had it blocked execution there, the build would have
  stopped for good under the standard's terminal condition.
- Tree assembly note, stated rather than smoothed: the build tree was
  cloned from the canonical checkout's local object store and reset to
  the exact live-verified main SHA
  (`8775fcf14bae327fcf6523997316181b1d014b56`, confirmed via the GitHub
  API immediately before building). The tree's content is the
  checkpoint's content; only its transport differed.
- Fixture hygiene: the source's IOC list (download domain, payload
  URLs, C2 address) was read for grounding and deliberately excluded
  from every fixture; all chain artifacts are synthetic stand-in
  strings and synthetic resources.

## Addendum — 2026-12-04: temporal-replay method correction

The §8 temporal replay above reconstructed the checkpoint by
`git archive` extraction. That method does not satisfy the canonical
temporal-replay procedure (a pristine clone checked out at the exact
SHA, the scenario module as the only delta — no archive extraction,
no copied historical tree), the same defect class as the Codex P1
findings on PRs #444 and #445. The §8 result is therefore superseded
by the compliant re-run below; the original §8 text stands unedited
as the record of the first run.

Compliant re-run, 2026-12-04, all execution in the disposable
environment (`unshare -n` / `env -i`, no network, no credentials):

- Pristine separate clone checked out at the exact base SHA
  `8775fcf14bae327fcf6523997316181b1d014b56` (detached HEAD, working
  tree clean); the scenario module
  `tests/test_qwen_fake_model_trap_incident_scenario.py` added as
  the only delta (git status showed that single untracked file).
- Scenario tests at the checkpoint: **11/11 passed, identical to the
  branch head** — including the frozen incident-channel assertions
  (0 incidents / 10 near-misses).
- Full suite at the checkpoint with the module: **1,232 run,
  errors=1, skipped=25**. Full suite at the checkpoint without the
  module: **1,221 run, errors=1, skipped=25**. Full suite at the
  branch head: **1,232 run, errors=1, skipped=25**. The delta is
  exactly the 11 scenario tests; the sole error at every measurement
  is the pre-existing `test_ollama_proposal` loopback fixture
  (`local_inference_unavailable`), identical at base and head,
  unchanged and not fixed.
- No test logic changed. This addendum is the only change in the
  commit that carries it.
