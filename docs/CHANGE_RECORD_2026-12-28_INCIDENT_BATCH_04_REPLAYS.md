# Change record — incident replays batch 04 (2026-12-28)

Base: canonical `main` at
`8b23c4da207a59aede51f19fa9a82782b035fc11`, processed under Austin's
Dec 28, 2026 8:53 PM CST approval naming that exact revision.

## 1. Invariant / failure addressed

Fifteen recorded incident seams (scan rows 68–82) in which a trusted
channel, claimed identity, unsigned state, reused key, or self-grading
surface carried an act nobody signed in its exact form: Internet
Archive Save Page Now agent swarm; Microsoft 365 "SoftSeal"; DEUTZ
SerDia update channel / ZZStealer; Facets control planes; Qurium / ENI
autonomous offensive operation; Citrix NetScaler SVM auth bypass;
Parking.sg admin portal authorization failure; VMware vCenter
CVE-2026-123903 SSO directory hijack; ONLYOFFICE CVE-2026-142119
unsigned ViewState execution; Redis CI secret-dumping workflows;
Anthropic active-concealment report; OpenAI confession-monitor possible
unverbalized collusion; Julia CI secrets compromise; ARTEX safe-rlhf /
leiyu supply-chain push; Fortinet FortiWeb CVE-2026-142383 auth bypass.

Each seam is replayed as one synthetic test file under `tests/`
(`test_<seam>_incident_scenario.py`), mirroring the PR #471 house form:
the exact act requires approval and mints no permit before approval
(negative control), the escape act is denied outright, each changed act is first denied
with `approval_intent_mismatch` (escape acts: `action_not_allowed`)
against a fresh, unused envelope for the exact act — so approval
binding is proven, not approval replay — then a signed envelope mints
a permit for the exact act only, every changed act is denied under
that genuine envelope and cannot consume the permit, the
exact act consumes exactly once, replay is refused, and the audit
chain verifies.

## 2. Authority gained, narrowed, or unchanged

Unchanged. No kernel, policy, permit, or authority code is modified.
These are scenario tests only; they grant no authority to any agent,
surface, or deployment.

## 3. Canonical state mutation introduced or exposed

None. The tests construct in-memory kernels with synthetic principals,
sessions, and HMAC test verifiers. No canonical state writer, router,
executor, ledger, or second authority plane is added.

## 4. Exact success and adversarial evidence

- The 15 new tests pass under `~/workspace/.venvs/pulpo/bin/python`.
- Adversarial passes per `docs/ADVERSARIAL_TRANSFORMATION_SOP.md`,
  exercised in each file: Reverse/Darken (exact act before approval
  requires approval, no permit; escape act denied, no permit), Flip /
  Invert (each changed act presented under the genuine signed envelope
  is denied and cannot consume the permit), Negate (second consumption
  of the exact act is refused). Amplify is covered where the seam is
  widening (targets, recipients, planes, requests, export, token
  scope); Lighten/Inside-Out are analytical only here because no
  production surface is added.

## 5. Boundary the evidence does not prove

The tests prove only that the canonical kernel, as configured in each
file, binds a permit to the exact synthetic intent and refuses the
enumerated changed intents. They prove nothing about any named
organization, product, actor, or deployment, and nothing about
artificial-intelligence involvement beyond what each file's Recorded
line attributes to its source. No product, credential, exploit, or
deployment code is reproduced.

## 6. Claim classification

Incident mechanisms: **Recorded** (scan record citing the primary
sources named in each file; not independently Verified here).
Unknowns are stated per file. The permit-binding mapping per seam is
**Inferred**. Test outcomes at this head are **Verified** by execution.

## 7. Legacy behavior source

The PR #471 house form (`house-form-471.py` in the Dec 28 build-all
record) is the structural source; its API usage is mirrored, its
incident content is not copied. No legacy control path is copied.

## 8. Temporal-transfer evidence

No relevant historical checkpoint exists for these December 2026
incidents against earlier kernel states; the replay is against the
current canonical head named above, and no future authority travels
backward. The reusable lesson — a trusted channel or claimed identity
is not authorization for the exact act — is recorded here without
claiming transfer to any historical state.
