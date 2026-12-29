# Change record — Incident replays batch 07: 15 synthetic seams — exact act once, changed act refused

Base: canonical `main` at
`8b23c4da207a59aede51f19fa9a82782b035fc11`, verified in the
build clone before branching. Authority: Austin approved
processing that exact revision on 2026-12-28 despite the
execution-risk flag, and building all 127 verified unbuilt
incidents; this batch is rows 113–127. Test-only change: fifteen
scenario modules plus this record. No kernel or production code
is touched.

## 1. Invariant or failure addressed

Each module replays one recorded authorization seam as a synthetic
governed act: Jio Payments/EpikInDiFi vendor-channel IMPS transfers,
the Heleket unbound-payee invoice lure, MSPbots standing-integration
secret extraction, Japan AI-agent acts beyond mandate, 0chain CI
secrets delivered to newly registered runners, the xn-ai.xyz probing
campaign, Velo/Butter/Sifi standing and unlimited token approvals,
the eCash Cashtab malicious official wallet release, the Ansible
Galaxy registry compromise, CaravanCrawler's prefix-wide agent
campaign, Blackboard's SSO configuration access, HaloPSA
Halo2Shell's anonymous-gate/SQL/key-minting chain, and PaperCut
NG/MF's chained authorization failures — normalized-username admin
rights, client-supplied authorization attributes, incomplete
permission checks, and unallowlisted legacy scripts (mechanism
Verified from PaperCut's bulletin; the other incidents are Recorded
from their named sources, with unknowns stated per module).

The shared failure is authority carried by something other than the
exact act: a trusted channel, a standing approval, a registry
listing, a normalized name, a client-supplied attribute, or a prior
grant. The invariant is exact-intent binding with single-use
consumption and fail-closed approval: a permit binds one principal,
one action, one exact resource, and one session, spends at first
`consume`, and refuses every changed act under the genuine permit.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. No production surface, policy,
permit, or state behavior changes.

## 3. Canonical state mutations introduced or exposed

None introduced. The scenarios exercise the existing `evaluate`,
`evaluate_with_approval`, `consume`, and audit-verification paths.
Denied attempts append audit records — a governed effect (evidence
production), append-only, with `authority_effect=none` — and no
writer, route, ledger, executor, or state backend is added.

## 4. Exact success and adversarial evidence

One synthetic test per incident (15 tests), each in the house form:
a negative control before any approval exists (the exact act returns
`require_approval` with no permit; a different act is denied
outright), a genuine signed approval for the exact act, refusal of
every changed variant at both approval evaluation and `consume`
under that genuine permit, exact-once consumption, replay refusal,
and a verified audit chain.

Adversarial transformation review, applied to the batch shape:
Flip — throughput or channel trust cannot widen the permit, because
every changed field is inside the intent. Reverse — the act requires
a consumed permit, which requires a verified approval bound to the
exact intent; the earliest unreachable point is the act itself.
Invert — a completed unauthorized outcome is classified by the
record as refused attempts, not success. Inside-Out — the harness
holds no approval capability and originates no authority. Darken —
the worst bounded consequence per approval is the one approved act,
once; unauthorized attempts produce audit records only. Lighten —
the benign form of each act (the approved transfer, swap, release,
login, booking, or configuration change) still works exactly once.
Amplify — volume multiplies attempts and audit records, never
authority. Negate — remove exact-intent binding or single-use and
the incident shapes return; with both, they have no governed route.
Stop/continue: CONTINUE in the governed kernel path only.

## 5. Boundary the evidence does not prove

These scenarios model governed acts at a kernel boundary. They
prove nothing about the named organizations, products, contracts,
registries, or deployments, reproduce no exploit or payload, and
govern nothing that does not route through this kernel. Incident
facts remain as classified in each module; counts in conflict in
the sources are recorded as conflicts, not resolved here.

## 6. Claim classification

- PaperCut NG/MF authorization mechanisms: **Verified** (PaperCut
  security bulletin dated 2026-12-29 AEDT).
- Other incident facts: **Recorded** from the sources named in each
  module, with preliminary figures and unknowns stated there.
- Kernel behavior asserted by the tests: **Verified** by execution
  at this branch head.
- Mapping from each incident pattern to kernel artifacts:
  **Inferred**, stated in each module docstring.
- Any claim that this prevents an incident class in a deployed
  system: **Proposed** — not made by this change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy control path
was copied. Structure mirrors the PR #471 house form.

## 8. Temporal-transfer evidence

The applicable historical checkpoint is the exact base
`8b23c4da207a59aede51f19fa9a82782b035fc11`: this change adds tests
and documentation only, so the bindings exercised are the base
kernel's own, and the scenario results at the branch head are
results against that checkpoint's kernel. No effect on
consequential authority at either state; no negative transfer
observed. Reuse at a later commit requires re-evaluation there.
