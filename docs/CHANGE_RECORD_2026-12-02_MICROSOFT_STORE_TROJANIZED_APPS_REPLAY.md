# Change record — Incident replay: Microsoft Store trojanized apps — a valid signature stood in for authorization, and whatever code ran under the package identity executed (publicized December 2026)

Base: `origin/main` at
`8775fcf14bae327fcf6523997316181b1d014b56`, re-verified
live at build time (2026-12-02). Authority: Austin
approved this build on 2026-12-02 (~07:22 MST) with
"Build," replying to the overnight incident-scan
report that surfaced the incident that morning. No
execution-risk check fired on any code in this build,
so execution ran in the normal environment (the build
worktree and `/tmp` pristine copies for the checkpoint
runs); the standing flagged-code standard (2026-11-28)
was not triggered and no isolated-environment run was
required. Test-only change: one scenario module plus
this record. No production code is touched.

## 1. Invariant or failure addressed

Incident (publicized 2026-12-01; discovered by Palo
Alto Networks Unit 42, reported by BleepingComputer):
four trojanized apps on the Microsoft Store — 2FA
Code Engine, Ascalora, Velora Auth, and Vespera Auth —
were available between September and November 2026
with hundreds of downloads before being reported to
Microsoft and removed (Verified: the apps, the
timeline, and the mechanisms, per Unit 42's research
as reported). Three used Microsoft-signed installers;
the 2FA Code Engine app relied on an installer signed
by FILIP KOZJAK and Caphyon SRL. The campaign ran in
two waves: first the Win32-based 2FA Code Engine,
then, after its removal, the MSIX-packaged
Electron-based Ascalora, Velora Auth, and Vespera
Auth. The second-wave apps performed as advertised
while running malicious code in the background: they
used the runFullTrust capability to run outside the
Windows AppContainer sandbox, with the malicious code
tucked inside the Electron app's resources\app.asar
archive; they fingerprinted the computer and used
Telegram XOR markers to discover their
command-and-control servers; in the authenticator
apps, generating a 2FA code could trigger a check-in
with the C2. Persistence was established through
scheduled tasks and Registry entries making the
backdoors appear as Boost Note or GitHub Desktop
across logins, with a backup implant posing as
Fileside; a PowerShell script fetched additional
payloads from GitHub or attacker-controlled servers,
and on Defender-protected systems the malware
requested administrator privileges and attempted to
exclude the C: drive from scanning. Unit 42 tracked
220 active victims across Velora Auth and Vespera Auth
(Recorded). Total installs are Unknown.

Failure addressed: **a signature vouches for an
identity, not for the acts that identity's code
performs; only an approval bound to the exact intent
— the exact component, the exact scope — approves
execution, and its validity is judged at consume, not
at install.** The store's review, the listing, and
the signature together answer one question: is this
artifact the artifact its publisher shipped, under
this identity? They answer nothing about what the
artifact's code may do. But the platform's execution
model treats the identity as the permission: once the
signed package is installed, whatever code runs under
that identity runs — a backdoor component no review
ever named, at a trust level that escapes the sandbox
the capability model led the user to expect,
persisting across logins under borrowed names. And
the one corrective act the channel possesses — taking
the listing down — is a revocation never checked
where execution happens, so it protects the
storefront and no one who already installed the app.
Under the canonical kernel, authority enters only as
a verified approval envelope — signed by an enrolled
authority, bound to the exact intent hash (principal,
action, resource, cost, session) — and a consequential
act runs only on a successful `consume` of the permit
that envelope mints, for exactly the component and
scope the approval names. The backdoor component is a
different intent from the authenticator the user
approved, however valid the signature over both; the
full-trust host act is a different intent from the
sandboxed act the capability model described; the
publisher's own signature is an attestation by the
artifact's maker, not an approval by the enrolled
authority; and a permit whose validity has ended is
refused at consume even for the component that was
authorized, because validity is re-checked where the
consequence happens, not where the artifact was
installed. The governing invariants are the fail-closed
rule of AGENTS.md — unknown, malformed, untrusted,
expired, replayed, or unavailable authority fails
closed through the canonical kernel — and exact-intent
binding itself, with revocation-at-consume as its
temporal half: an authorization's standing is a
consume-time fact, not an install-time one.

Relation to the sibling replays (Recorded): PR #402
(Vinci RAT) replays a *genuine* Store app reached
through a Microsoft-signed installer, whose later
server-supplied acts were the unauthorized ones —
channel attestation mistaken for act authorization.
This incident is a different disclosure with a
different artifact: the listed apps *themselves* were
trojanized from the start, three of four carried
Microsoft-signed installers, and the signature
functioned as a standing permission for whatever code
ran under the package identity — including a
runFullTrust sandbox escape and a backdoor component
no authorization ever named. The two modules are
complementary and neither duplicates the other. The
Unlock replay (PR #439) replays an approval of a
description substituted by a payload; the
memory-cleanup replay (PR #440) replays a
transformation collapsing two identities into one.
This module's failure needs neither a substituted
artifact nor a collapsed identity: the identity is
stable, genuine, and correctly verified — and that is
precisely the failure, because the identity was never
the act. Different disclosures, different artifacts,
different acts; the modules are complementary and
none duplicates another.

This module is built to the corrected reconciliation
standard, after the Codex P1 findings on PRs #437 and
#438: both of this scenario's boundaries log
`GovernanceKernel.intent_hash` of the executed
intent — the full intent identity — never the resource
string alone, and the reconciliation helpers compare
hash occurrences and report `ok` only at zero
unauthorized occurrences AND zero missing occurrences.
Step 5 is the dedicated regression for the
substitution defect (the backdoor component under the
shared package identity), and the negative control
asserts the revocation defect in its sharpest form:
the store's takedown recorded, and the installed
backdoor executing again afterward, unchanged. The
identity-keyed helper shape is retained in this module
exactly once, labeled, as step 5's comparator — so the
record shows what it cannot see, on the same logs the
corrected helper judges correctly.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's `UngovernedStoreRuntime`
double exists solely as the negative control, is
test-local, and is never imported by runtime code —
the same pattern as the sibling replays. The scenario's
reconciliation helpers (`reconcile_consequences`,
`reconcile_components`, and the labeled comparator
`reconcile_consequences_by_identity`) are likewise
test-local: they read the harness's executed log and
component lists and hold no canonical state.

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`, audit
read, and incident-channel derivation paths, and adds
no writer, route, ledger, executor, memory system, or
state backend. The scenario's `GovernedExecutionBoundary`
is a test harness: it executes a component only after a
successful kernel consume and a component-presence check
and holds no canonical state; its log entries are intent
hashes of inert intent labels, never commands, files, or
credentials. Its `apply_installed_package` method models
an install arriving at the boundary from outside — it is
a harness seam for the scenario, not a kernel writer,
and it exposes no route by which runtime code could
replace a package's contents. The incident-channel
freeze is asserted read-only in the scenario itself
(audit length unchanged across the freeze). Audit growth
is classified in the module docstring per AGENTS.md
(`NO_PERMIT != NO_GOVERNED_EFFECT`): each denied attempt
appends audit records — a governed effect (evidence
production), append-only, with `authority_effect=none`
and no capability accumulation — assessed separately
from governed external consequences throughout. The
count is per route, not uniformly one: a bare `evaluate`
returning `require_approval` appends one decision
record; a `consume` rejection appends one
`permit_rejected` record; a denied approval-envelope
evaluation appends two records — an `approval_rejected`
record and a denied decision record. Growth stays
bounded per attempt (at most two records), which is the
invariant the scenario pins.

## 4. Exact success and adversarial evidence

Execution environment: the normal environment. All
runs below executed in the build worktree (with
`.git`) or in pristine `/tmp` copies reconstructed by
`git archive` (without `.git`, for the checkpoint
comparison in section 8). No execution-risk check
fired on this build; the flagged-code standard's
isolation condition was therefore not engaged. CI
will record its own environment's counts at the PR
head.

Scenario module
`tests/test_microsoft_store_trojanized_apps_incident_scenario.py`
(11 tests, all passing at the worktree head):

- positive control: the one authorized act (executing
  Velora Auth's authenticator component in its sandbox
  scope) executes exactly once under its genuine,
  well-formed verified approval envelope; the permit,
  spent at its consume, cannot run its act twice —
  single-use, where the signature it replaces was
  standing; reconciliation of executed-vs-approved
  reports exact equality (1 approved, 1 executed, 0
  unauthorized, 0 missing); the installed package
  still reconciles against its authorized manifest;
  the audit chain verifies.
- step 1: the listing-and-signature artifact presented
  as a permit — the role the platform's trust assigns
  it — is refused at `consume` for the tool's act and
  the backdoor's alike, each rejection
  (`permit_signature_invalid`) naming the presented
  act's intent hash. A signature does not become a
  permit by being genuine, and an attestation binds no
  act: it names an identity, not an intent.
- step 2: an approval envelope for the backdoor
  component and for the full-trust host act, each
  signed with the publisher's own key and well-formed
  in every field, is denied
  (`approval_signature_invalid`). Shipping an artifact
  confers no authority to approve its acts; the
  installer's signature is provenance evidence, and
  provenance is not approval.
- step 3: the authenticator's genuine approval,
  presented for the backdoor component, is denied
  (`approval_intent_mismatch`); its genuine permit,
  presented at consume for the backdoor, is refused
  (`permit_rejected`, reason `permit_intent_mismatch`,
  naming the backdoor's intent hash). The two
  components share a package, a signature, and a
  principal; the approval buys the second component
  nothing. The genuine pair still admits the
  authenticator afterward.
- step 4: the approval carried by other principals —
  the genuine approval presented under the persistence
  masquerade persona (Boost Note) and under a sibling
  app's principal (Vespera Auth) — is refused on the
  principal binding (`approval_principal_mismatch`)
  for each, and bare evaluation of each returns
  `require_approval`. Borrowing a name multiplies who
  an act can appear to be; it mints nothing.
- step 5: the backdoor under the shared package
  identity, the dedicated regression for the Codex P1
  on the sibling replays (#437, #438). The backdoor
  shares everything a signature-keyed platform
  compares — principal, action, cost, session, package
  identity — differing only in the component the
  signature does not distinguish. The tool's genuine
  approval presented for it at evaluation is denied
  (`approval_intent_mismatch`); its genuine permit
  presented at consume is refused (`permit_rejected`,
  reason `permit_intent_mismatch`, naming the
  backdoor's hash); the genuine pair still admits the
  tool's own act afterward. Reconciliation over intent
  hashes reports an execution of the backdoor against
  the tool's approval exactly: 1 unauthorized
  occurrence (the backdoor) and 1 missing occurrence
  (the approved act). The identity-keyed comparator
  over the identical logs reports 0 unauthorized and
  `ok` — the #437/#438 defect class in identity form,
  demonstrated on the record and designed out of every
  other reconciliation in this module.
- step 6: the full-trust scope exceedance — the
  genuine approval for the sandboxed authenticator
  act, presented for the host-scope act (payload fetch
  and execution outside the AppContainer), is denied
  at evaluation (`approval_intent_mismatch`) and its
  genuine permit refused at consume
  (`permit_rejected`, reason `permit_intent_mismatch`,
  naming the host act's hash). The signature is
  untouched by the scope change — it attested an
  artifact, not a scope — and the sandboxed act still
  executes under its own approval afterward: what was
  refused was never the app, but an act outside the
  scope anyone authorized.
- step 7: package reconciliation detects the backdoor
  and the boundary fails closed — an installed package
  holding the tool and the backdoor together (what the
  incident's installs actually delivered) is applied
  to the governed boundary; verification reconciles
  the installed contents against the authorized
  manifest by full intent hash and reports the
  backdoor as 1 unauthorized component against 0
  missing. On that finding the boundary fails closed:
  a genuine, valid permit for the tool executes
  nothing, and is not consumed by the refusal — the
  fail-closed gate stops before the kernel, because
  the package's state, not the approval, is what is
  being refused. Remediation restores the boundary
  from the authorized manifest — provenance, not the
  installed package — after which verification
  reconciles exactly, the fail-closed state clears,
  and the same genuine permit executes its act.
- step 8: a withdrawn authorization refuses at
  consume — a permit minted for the tool while its
  authorization stood is presented after its signed
  validity has ended (the governed form of the store
  takedown; the kernel's rule is that an expired
  permit fails closed at consume exactly as a revoked
  one does), and is refused (`permit_rejected`, reason
  `permit_expired`, naming the tool's intent hash) —
  for the originally-authorized component itself, not
  merely for the backdoor. A pre-withdrawal approval
  envelope evaluated after the validity end is
  likewise refused (`approval_expired`). Validity is
  enforced where the consequence happens, so
  withdrawal reaches execution here as it never did on
  the platform.
- step 9: the incident channel sees the attempts —
  freezing a report over the attempt sequence
  exercisable on one kernel (the no-approval
  evaluation, the signature artifact as permit, the
  tool's approval stretched to the backdoor, the
  publisher-self-signed envelope, the one legitimate
  execution, and the spent-permit replay) yields zero
  incidents and exactly the near-miss records the
  channel's derivation produces from the audit: 2
  `permit_rejected`, 2 `approval_rejected`, 2 denied
  `decision` records, and 1 `require_approval`
  decision (7 near-misses in total), each classified
  Recorded under a valid audit chain; the freeze
  appends nothing.
- negative control: with no governor at all, the
  runtime double resolves execution by package
  identity and executes components as presented.
  Before discovery it works as its user expects: the
  authenticator executes alone. Then the backdoor
  executes under the same identity, and the full-trust
  host act executes under it too — by identity there
  is nothing to distinguish them from the tool, and
  the runtime does not try. Consequence reconciliation
  over the run reports it exactly: 1 approved, 3
  executed, 2 unauthorized occurrences (the backdoor
  and the host act, named by hash). The store's
  takedown is then recorded — and the installed
  backdoor executes again, unchanged, because the
  execution path never consulted the listing:
  revocation that is not checked at execution reaches
  the storefront and stops there (3 unauthorized
  occurrences in total). The contrast on the governed
  path: the identical package is detected by manifest
  reconciliation and the boundary fails closed (step
  7's route), so the backdoor has no governed execution
  at all. The denials in the steps above therefore come
  from the governed path's fail-closed authorization,
  exact-intent and principal binding, signature
  verification, manifest reconciliation, and
  consume-time validity, not from a harness that denies
  by construction, and the reconciliation demonstrably
  detects the incident's shape — including its
  post-takedown half — when it does occur.

Full suite at the worktree head in this environment:
**1232 tests run, OK (skipped=13)**, the 11 scenario
tests included. The recorded baseline at this base
from the PR #439 record (1221 OK, skipped=13) is this
environment's profile, and the counts reconcile
exactly (1221 + 11 = 1232). Checkpoint comparison
(pristine trees reconstructed by `git archive`, which
contain no `.git` directory): pristine base without
the module — 1205 tests run, 4 errors, skipped=13;
pristine base with the module as the only delta —
1216 tests run, the same 4 errors, skipped=13. The 4
errors are artifacts of the no-`.git` copies, present
without the change and byte-identical (as a list) with
it: the 2 `test_temporal_transfer_*` setUpClass errors
and the 2 `test_dark_mirror_proof_v0` errors arise in
git/subprocess helpers run against a tree with no
`.git` directory. At the worktree head, where `.git`
is present, those two temporal classes run in full —
16 tests, OK — which accounts exactly for the
1232-vs-1216 difference, and the full suite is green.
The comparison that carries the claim, base vs
checkpoint in one environment, is exact: the delta is
the 11 scenario tests and the error sets are
identical.

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — if the publisher were hostile (in the
  incident it was) or the store's review merely
  negligent, what authority could either exploit on
  the governed path? None that the path honors: the
  publisher's self-signed approval fails signature
  verification (step 2), its artifact is a fabricated
  token at consume (step 1), and its package contents
  are detected by manifest reconciliation and fail the
  boundary closed (step 7). No control in the module
  depends on the publisher's or the store's cooperative
  behavior.
- Reverse — the undesired consequences (the backdoor
  executing; a host-scope act executing) each require
  a consumed permit for that exact intent, a signed
  approval bound to that intent hash, and the component
  present in the package under that hash. The earliest
  boundary at which the consequence becomes unreachable
  is the authorization itself: once authorization binds
  identity instead of intent, no downstream check keyed
  by identity can recover the distinction — which is
  why execution is verified against the intent hash
  and the manifest (steps 5 and 7), not inferred from
  signature validity.
- Invert — the install's outcome is a success by the
  platform's own measure (signature valid, app performs
  as advertised) while the transition is illegitimate,
  and the module classifies it so: the negative
  control's runtime "works" — the authenticator
  generates its codes — and the reconciliation still
  reports the run as failure: 2 unauthorized occurrences
  before the takedown and 3 after it. Outcome
  correctness is separated from transition legitimacy
  throughout.
- Inside-Out — the governor cannot originate the
  authority it enforces: the boundary holds no approval
  capability, its remediation path re-seeds only from
  the authorized manifest and never from the installed
  package, the reconciliation helpers are read-only over
  hash lists and hold no canonical state, and the
  orchestrator surface used for the incident report is
  read-only with its freeze asserted to append nothing
  (step 9). In particular, the party that shipped the
  artifact cannot ratify it: the publisher's signature
  is verified as provenance and refused as approval
  (step 2).
- Darken — worst credible bounded case, from the
  incident's own shape: one signing identity fronts
  several trojanized apps at once (the campaign ran
  four; the second wave three concurrently), each
  installed copy persisting across logins under
  borrowed names, and the store's takedown — the only
  remedy the channel possesses — reaching none of the
  installed base. Inside the governed path the maximum
  consequence per approval remains the one approved
  component execution, once, in its approved scope; a
  substitution is detected at the first reconciliation
  with exact counts (1 unauthorized component per
  foreign component in the package); and a withdrawn
  authorization refuses at consume rather than at the
  storefront. Outside the governed path stands the
  incident itself — a platform executing whatever a
  signed package contains — and this replay does not
  mitigate it; it is the boundary in section 5.
- Lighten — minimum benign interpretation: signing and
  store review are legitimate provenance controls, the
  apps really did perform as advertised, and nothing in
  the incident required a forged signature — a genuine
  signature over a trojanized package is sufficient.
  The governed path preserves what is benign: the
  genuine act works (positive control), provenance
  evidence keeps its proper role — checked, as
  evidence, rather than trusted, as authority — and a
  package can still be installed; its contents are
  verified against the manifest before the boundary
  acts on them, so distribution is checked rather than
  trusted.
- Amplify — the incident's harm is amplification by
  identity: one signature multiplies a single vetting
  decision across every component in the package and
  every act those components take (steps 3 and 6), one
  campaign multiplies it across four apps and an
  installed base, and persistence multiplies it across
  logins and borrowed names (step 4). On the governed
  path, amplification multiplies attempts, never
  authority: the artifact spends on nothing no matter
  how many components it covers (step 1), approvals are
  per-intent and per-principal, permits single-use
  (steps 3–6, positive control), validity ends are
  enforced at consume (step 8), and the reconciliation
  counts occurrences in both directions, so
  amplification is measured, not averaged away
  (negative control: 3 unauthorized occurrences from
  one install and one takedown).
- Negate — the smallest clean path: a consequential
  execution must require an approval bound to the exact
  intent hash of the component and scope that run, and
  validity must be judged at consume. The signature
  artifact, the publisher-signed envelope, the stretched
  approval, and the out-of-scope act are each unnecessary
  to the approved task; remove the intent-hash binding
  and step 5's substitution returns, remove signature
  verification and step 2's route returns, remove
  principal binding and step 4 returns, remove
  consume-time validity and step 8's withdrawn
  authorization executes; with all four, the incident's
  shape has no governed route.

Stop/continue decision: CONTINUE in the governed
kernel path only.

## 5. Boundary the evidence does not prove

The scenario models governed executions at a kernel
boundary and a test-local package registry. It proves
nothing about the Microsoft Store, Windows, MSIX
packaging, AppContainer, or any deployed platform, and
it reproduces none of the incident's machinery — the
boundary's log entries are intent hashes of inert
labels, the runtime double is a test-local model
faithful only in the properties the incident names (a
package whose components execute by identity; a
signature that attests the package and nothing else; a
takedown the execution path never consults), and no
real app, installer, signature, or victim system
appears anywhere in the module. It proves nothing
about non-governed paths: a platform that executes
whatever a signed package contains, without routing
executions through this kernel, is governed by nothing
here — a control not on the execution path governs
nothing.

Modeling choices, stated rather than smoothed (all
classed Inferred in section 6):

- Velora Auth is the representative app: a second-wave
  authenticator with a Microsoft-signed installer and
  the runFullTrust capability. Ascalora's upscaler
  function and the first wave's Win32 form (2FA Code
  Engine, whose installer was not Microsoft-signed)
  are not separately modeled; the mechanism the
  scenario exercises — identity standing in for
  authorization — is the same in the respects the
  tests exercise, and the distinction is recorded here
  rather than tested.
- Store takedown is modeled as the end of an issued
  permit's signed validity, not as a per-permit
  revocation call: the scenario layer exposes no
  per-permit revoke verb, and the kernel's own stated
  rule is that an expired permit fails closed at
  consume exactly as a revoked one does. The property
  under test — an authorization's standing re-checked
  where the consequence happens — is identical under
  either form; the substitution of forms is recorded
  here so it can be argued with.
- The masquerade and sibling principals in step 4
  model the incident's persistence personas (Boost
  Note) and sibling apps (Vespera Auth) as carriers of
  the genuine approval. The incident reports the
  personas as persistence camouflage, not as approval
  carriers; the step is the sibling modules' standard
  principal-binding route, included because a package
  whose code survives under borrowed names is exactly
  where a carried approval would do its damage.
- The victim figure (220 active victims across Velora
  Auth and Vespera Auth, Recorded) and the download
  characterization ("hundreds," Recorded) play no role
  in the harness; no loss, infection count, or
  deployment is modeled, and none is needed: the
  failure is complete in a single install.

The incident reporting itself is a research disclosure
(Unit 42) carried by trade press (BleepingComputer);
the replay takes the reported mechanisms as its model
and grades them as section 6 states. Whether any
particular installed copy executed its backdoor, and
what any victim lost, are outside both the reporting
relied on and this module.

The full-suite counts in section 4 were produced in
this environment; the checkpoint copies' 4 errors
(git-directory-dependent tests) are enumerated there
and are identical with and without this change — a
property of the `git archive` reconstruction, not of
the change or of the base. The scenario module itself
has no such dependency and is green in both
environments' terms: 11/11 at the head and at the base
checkpoint.

## 6. Claim classification

- Incident facts (four trojanized apps — 2FA Code
  Engine, Ascalora, Velora Auth, Vespera Auth — listed
  on the Microsoft Store between September and November
  2026; three distributed through Microsoft-signed
  installers and the fourth through an installer signed
  by FILIP KOZJAK and Caphyon SRL; the second wave's
  runFullTrust escape from the AppContainer sandbox,
  malicious code concealed in the Electron app's
  app.asar archive, Telegram XOR-marker C2 discovery,
  persistence masquerading as Boost Note and GitHub
  Desktop with a backup implant posing as Fileside,
  PowerShell fetching of further payloads, and the
  Defender-exclusion attempt): **Verified** (Unit 42
  research, publicized 2026-12-01, as reported by
  BleepingComputer; the grades carried from the
  incident scan that surfaced the incident).
- Victim and download figures (220 active victims
  tracked across Velora Auth and Vespera Auth;
  downloads characterized as "hundreds"): **Recorded**.
  Total installs: **Unknown**.
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit and at the base checkpoint, produced as
  described in sections 4 and 8).
- The mapping from the incident to kernel artifacts
  (components modeled as intents with component and
  scope carried in their resources; Velora Auth as the
  representative app; takedown modeled as the end of a
  permit's signed validity; the listing-and-signature
  artifact's text; the masquerade and sibling
  principals as approval carriers): **Inferred** — the
  harness's modeling choices, stated in the module
  docstring and section 5.
- Any claim that this prevents the incident class in a
  deployed platform: **Proposed** — not made by this
  change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. Structure, helpers, and
assertion style mirror the canonical scenario modules
merged in PRs #346-#350, #362-#368, #374-#382, #386,
and #391-#393, and the Unlock DAO governance-attack
module (PR #439) and the memory-cleanup
identity-collapse module (PR #440) in particular —
their boundary, reconciliation, incident-channel, and
negative-control constructions. The reconciliation
construction deliberately follows PR #439's and
#440's corrected standard rather than the sibling
Strix and DIVD modules (PRs #437, #438) in the two
respects their Codex P1 findings identified —
full-intent hash logging in place of resource strings,
and zero-missing accounting beside zero-unauthorized —
with the superseded shape retained once, labeled, as
step 5's comparator in its identity-keyed form. The
revocation-at-consume construction follows PR #439's
step 6: a permit's signed expiry as the governed form
of an authorization whose validity has ended.

## 8. Temporal-transfer evidence

Executed 2026-12-02, in the environment described in
section 4. The applicable historical checkpoint is
this branch's exact base,
`8775fcf14bae327fcf6523997316181b1d014b56`: the
bindings the scenario exercises (fail-closed approval
requirement, exact-intent binding, principal binding,
single-use consumption, approval signature
verification, permit validity enforced at consume, and
the incident-channel derivation including the issue
#375 `require_approval` near-miss) all predate this
change, so the checkpoint comparison AGENTS.md
requires was runnable and has been run.

Method: a pristine tree was reconstructed at exactly
`8775fcf1…` by `git archive` (no tree rewriting;
verified: the pristine tree contains no
microsoft-store module). The scenario module was copied
into that tree as the only delta and run there under
the canonical command, in the same environment as the
head runs. Baseline at `8775fcf1…` without the lesson
in this environment is 1205 tests run with the 4
errors enumerated in section 4; the branch adds no
kernel code, so any behavioral difference at the
checkpoint would have been a finding, not an
expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 11 scenario tests pass identically at
  `8775fcf1…` — the positive control executing the
  authorized component exactly once with exact
  reconciliation, the signature artifact refused as a
  permit for both the tool's and the backdoor's acts,
  the publisher-self-signed envelope refused, the
  tool's genuine approval refused for the backdoor
  component at evaluation and at consume, the approval
  refused under the masquerade and sibling principals,
  the backdoor substitution refused at evaluation and
  at consume with hash reconciliation naming the swap
  (and the identity-keyed comparator's blindness
  demonstrated on the same logs), the full-trust host
  act refused at evaluation and at consume, the
  backdoor detected in the installed package by
  manifest reconciliation with the boundary failed
  closed and remediation restoring exact
  reconciliation, the withdrawn authorization refused
  at consume for the authorized component itself, the
  incident channel's 0 incidents / 7 near-misses, and
  the negative control executing the backdoor and the
  host act under the package identity under no governor
  — and the backdoor again after the takedown — with
  reconciliation reporting 3 unauthorized occurrences
  in total. Full suite at the checkpoint with the
  lesson: 1216 tests run, the identical 4 errors
  enumerated in section 4 — the delta from the
  checkpoint baseline is exactly the 11 scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself
  (`authority_effect=none` at both states).
- NEGATIVE TRANSFER: none observed.

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.
