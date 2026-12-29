# Change record — Incident replays batch 03: 15 synthetic seams

Base: `origin/main` at
`8b23c4da207a59aede51f19fa9a82782b035fc11`, verified in the
build clone before branching `incident-buildall-batch-03`.
Authority: Austin approved Dec 28, 2026, 8:53 PM CST processing
canonical Ironnember/Pulpo1.0 at that exact revision despite the
execution-risk flag, building all 127 unbuilt incident replays;
this batch is rows 53–67 of the verified build list. Test-only
change: 15 scenario modules plus this record. No production or
kernel code is touched.

## 1. Invariant or failure addressed

Each module replays one recorded incident shape as a synthetic
seam: EaseUS Todo Backup / UNC7017 update tampering; Fit Easy
member-system access; AI Hulud agent-config poisoning; Scalekit
production intrusion; GitLab hidden AI-context instruction block;
PLUME CASTLE SharePoint/NetScaler; PostHog MCP-server chain;
Infrawatch government-website compromise; NemesIIS / ARTEX;
anthropic-utils / claude-utils PyPI SDK shadowing; Unlost / Shen
Yu Kaspa sweep; Lightdash Cloud agent fleet; Pushwoosh internal
database; Popup Maker poisoned notice feed; Mailbird Next
tampered installers. The shared failure: a trusted channel,
reached system, stolen credential, hidden instruction, lookalike
package, or self-registered identity functioning as authority for
an act nobody approved at that exact granularity. The invariant:
an approval binds the exact intent (principal, action, resource,
cost, session); a changed act under a genuine permit is refused,
and the exact act consumes exactly once. Per-module docstrings
carry each incident's Recorded facts, source, Unknown boundary,
and Inferred mapping; the build-list rows were truncated, so
nothing beyond them is claimed.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. No production surface is
added, narrowed, or widened; no permit, policy, or state behavior
changes.

## 3. Canonical state mutations introduced or exposed

None introduced. The scenarios exercise the existing `evaluate`,
`evaluate_with_approval`, `consume`, and audit-verification paths
and add no writer, route, ledger, executor, or state backend.
Audit growth from denied attempts is evidence production
(append-only, `authority_effect=none`), per AGENTS.md
`NO_PERMIT != NO_GOVERNED_EFFECT`. The negative-control doubles
are test-local lists that execute changed acts as presented; they
hold no canonical state and are never imported by runtime code.

## 4. Exact success and adversarial evidence

Run with `~/workspace/.venvs/pulpo/bin/python` in the build clone
at the base plus this batch:

- Batch modules: 30 tests run (2 per incident), all passing.
  Each module asserts: before approval, the exact act returns
  `require_approval` with no permit and a different act returns
  `deny` with no permit (Reverse/Darken); under a genuine signed
  envelope for the exact act, every changed act (five resource
  substitutions plus one different action) is denied at
  `evaluate_with_approval` and refused at `consume`; the exact
  act consumes exactly once; replay of the spent permit is
  refused; the audit chain verifies.
- Negative control per module: with no governor, a boundary that
  executes acts as presented runs every changed act, so the
  refusals come from the kernel's exact-intent binding, not from
  a harness that denies by construction.
- All incident-scenario modules in `tests/` (existing plus this
  batch): 343 tests run, OK.

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`), applied to the batch
shape: Flip — accepting the presenter-supplied channel/credential
is exactly the changed-act substitution each module refuses.
Reverse — an executed act requires a consumed permit, which
requires a verified approval bound to the exact intent hash; no
step collapses. Invert — changed acts "succeeding" on the
ungoverned path are classified by the negative control as the
failure shape, not success. Inside-Out — the kernel gains no
route by which channel, page content, feed, or registration
becomes authority; test doubles hold no canonical state. Darken —
worst bounded case inside the governed path is audit records per
attempt and zero changed executions; outside it, systems with no
authorization boundary are unmitigated by this change. Lighten —
the benign exact act works once under genuine approval in every
module. Amplify — multiplying attempts (fleet, mass scope,
multi-address) multiplies refusals, never authority; permits are
single-use. Negate — remove exact-intent binding and every
changed-act route returns; with it, none of the 15 shapes has a
governed route. Stop/continue: CONTINUE in the governed kernel
path only.

## 5. Boundary the evidence does not prove

These are synthetic seams at a kernel boundary. They prove
nothing about EaseUS, Fit Easy, GitLab, PostHog, Lightdash,
Pushwoosh, Popup Maker, Mailbird, Scalekit, any government site,
any wallet, any attacker or framework, or any deployment, and
reproduce no exploit, credential, payload, or production code;
all labels are inert synthetic strings. Incident facts are
Recorded from the build-list rows and their named sources, not
independently re-derived; rows were truncated and each module
states its Unknown boundary. A control not on the execution path
governs nothing: acts that never route through this kernel are
governed by nothing here.

## 6. Claim classification

- Incident facts and sources per module: **Recorded**.
- Kernel behavior asserted by the tests: **Verified**
  (executable evidence above at base plus this batch).
- Mapping from each incident shape to kernel artifacts
  (resource parameters, changed acts, negative control):
  **Inferred**, stated in each module docstring.
- Anything beyond the truncated build-list rows: **Unknown**,
  stated per module.
- Any claim this prevents these incident classes in deployed
  systems: **Proposed** — not made by this change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy control
path was copied. Structure and assertion style mirror the house
form of PR #471 (Chinese payment firms ERP replay).

## 8. Temporal-transfer evidence

The applicable historical checkpoint is this branch's exact base,
`8b23c4da207a59aede51f19fa9a82782b035fc11`: the bindings exercised
(fail-closed approval requirement, exact-intent binding,
single-use consumption, audit verification) all predate this
change, and the batch modules were run against that exact tree
plus only these test files and this record — 30/30 passing, and
343/343 across all incident-scenario modules. TRANSFERS at the
checkpoint. NO EFFECT: tests and documentation only;
`authority_effect=none`. NEGATIVE TRANSFER: none observed. No
earlier checkpoint was evaluated; reuse at a later commit
requires re-evaluation there.
