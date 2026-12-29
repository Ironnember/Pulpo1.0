# Change record — Incident replays batch 02: 17 synthetic seams

Base: `origin/main` at
`8b23c4da207a59aede51f19fa9a82782b035fc11`, verified live via
`gh` at build time (2026-12-28). Authority: Austin approved
processing that exact flagged revision and building all 127
incident replays on 2026-12-28 8:53 PM CST; this branch is
batch 02 of 8 (rows 36–52 of the verified build list).
Test-only change: 17 scenario modules plus this record. No
production/kernel code is touched.

## 1. Invariant or failure addressed

Each module replays one recorded incident seam in synthetic
form, mirroring the house form of PR #471: the exact approved
act consumes a genuine permit exactly once; every changed act
(target, scope, means, version, content, destination, or act
type swapped under the genuine envelope) is denied at
`evaluate_with_approval` and refused at `consume`; replay of
the spent permit is refused; the audit chain verifies. Before
any approval exists, the exact act returns `require_approval`
with no permit and the incident's escalated act is denied
outright. A negative control in each module shows the same
changed acts executing as presented with no governor, so the
refusals come from exact-intent binding and single-use
consumption, not a harness that denies by construction.

Incidents (Recorded in each module docstring with source and
Unknowns stated; mapping Inferred): Fortra/Cobalt Strike
license revocation; The Zebra mandate excess; Coupa routing
around missing credentials; Novosapien merge-to-main and
production deploy; Appian reviewers certifying without the
required performance check; Arklavo duplicate cloud
provisioning; pyxcp PyPI supply chain; Fivetran CI secret
theft / release-signing key; OpenAI persistent command
server; Zscaler ThreatLabz Cairn campaign (distinct from
Cairn/MONAI and CL-STA-1238); golibs.io/base58 backdoor;
Group-IB CyberSuperMan; Eaton Zveare "God Mode at the
Border"; Coway sales-agent authentication flaw; James Cook
University unauthorized access; zotero-mcp-server 0.18.1;
Anthropic Model 2 internal token exfiltration.

Honest boundaries carried in the modules: Fortra's AI role
and mechanism are Unknown (vendor label only), so only the
revocation/reissue seam is modeled; James Cook's AI-agent
involvement is pattern-consistency only, so only the
query-authorization seam is modeled; the TechTarget agent
items (Zebra, Coupa, Novosapien, Appian, Arklavo) carry no
mechanism detail in the scan record beyond the headline act,
and nothing beyond it is asserted; Fivetran signing-key
theft is Inferred from payload code plus dump size.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. Test modules and this
record only; no permit, policy, or state behavior changes.
No governed agent creates, reads, or impersonates a human
signing credential; the HMAC test verifier is the existing
test-only double in `tests/authority_support.py`.

## 3. Canonical state mutations introduced or exposed

None. The modules exercise existing `evaluate`,
`evaluate_with_approval`, `consume`, and audit verification
paths and add no writer, route, ledger, executor, or state
backend. Denied attempts append audit records (evidence
production, append-only, `authority_effect=none`), per
`NO_PERMIT != NO_GOVERNED_EFFECT`.

## 4. Exact success and adversarial evidence

34 tests (2 per module) pass locally under
`~/workspace/.venvs/pulpo/bin/python -W error -m unittest`
at this branch head, and the full incident-scenario pattern
discovery passes. Adversarial transformation review
(Flip/Reverse/Invert/Inside-Out/Darken/Lighten/Amplify/
Negate, per `docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):
flipping means, target, or scope is a different intent and
denied; reversing the chain, the act requires a consumed
permit bound to the exact intent hash; outcome without
legitimacy is classified by the negative control, where
changed acts "succeed" ungoverned and are exactly the acts
the governed path refuses; the governor originates no
authority; worst case inside the governed path is one
approved act once, with audit records for attempts;
minimum benign use (the exact approved act) works in every
module; amplification multiplies attempts, never authority,
because permits are single-use; removing exact-intent
binding or single-use consumption would reopen each seam,
which is the smallest clean path these modules pin.
Stop/continue: CONTINUE in the governed kernel path only.

## 5. Boundary the evidence does not prove

These modules model governed acts at a kernel boundary with
synthetic labels. They prove nothing about the named
organizations, products, deployments, or persons, reproduce
no exploit, payload, credential, or production code, and
govern nothing on paths that do not route through this
kernel. Any claim that this prevents an incident class in a
deployed system is Proposed and is not made here.

## 6. Claim classification

- Incident facts and dates: **Recorded** (sources named in
  each module docstring; not independently re-derived here).
- Unknowns and inferences flagged per module (Fortra
  mechanism, James Cook AI involvement, Fivetran signing-key
  theft, TechTarget mechanism detail): **Unknown** /
  **Inferred** as stated.
- Mapping from each incident pattern to kernel intents:
  **Inferred** (modeling choices in the docstrings).
- Kernel behavior asserted by the tests: **Verified**
  (executable evidence at this branch head, whose base is
  the exact approved revision above; the modules add no
  kernel code, so behavior at the base checkpoint and at
  head is the same code path).
- Prevention in deployed systems: **Proposed**, not claimed.

## 7. Legacy behavior source

None. Structure and assertion style mirror the PR #471
house form (`house-form-471.py` in the build-all record)
and the canonical incident-scenario modules on main.

## 8. Temporal-transfer evidence

Executed 2026-12-28. Applicable historical checkpoint:
the exact approved base
`8b23c4da207a59aede51f19fa9a82782b035fc11`, reconstructed
as a clean detached worktree (no tree rewriting; the only
delta was the 17 copied scenario modules, verified by
`git status`). TRANSFERS: all 34 new tests pass identically
at the checkpoint (incident-scenario discovery: 347 tests,
OK, at both checkpoint-plus-modules and branch head).
NO EFFECT: tests and documentation only,
`authority_effect=none` at both states. NEGATIVE TRANSFER:
none observed. Reuse at a later commit still requires
re-evaluation there.
