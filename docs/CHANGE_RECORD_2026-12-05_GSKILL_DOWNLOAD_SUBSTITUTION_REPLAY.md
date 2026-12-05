# Change record — Incident replay: the G.SKILL download substitution — the vendor's trusted channel as the delivery path, and the check the execution point never ran (2026)

Base: `origin/main` at
`aaa1ee8b399133b9c7f25a8ced5a371db2c8211f`, re-verified
live at build time (2026-12-05) by `gh` against the
remote and by a fresh clone; this branch was cut from
that exact SHA. Authority: Austin approved this
replay's build on 2026-12-05, from the incident scan
that surfaced the incident the same day. Test-only
change: one scenario module plus this record. No
production code is touched.

## 1. Invariant or failure addressed

Incident (Recorded, from BleepingComputer's reporting
of 2026-12-04, "G.SKILL website hacked to distribute
malware in software downloads,"
https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/,
convergent with Cyber Security News' coverage of the
same day): attackers altered software download links
on the official website of G.SKILL, a computer memory
and gaming-peripherals manufacturer, so the links
pointed at a lookalike domain, gskill.cfd —
registered 2026-12-01 through NiceNIC, hosted on a
server in Hungary. A reader alerted BleepingComputer
after the uBlock Origin extension blocked access to
the external domain, and BleepingComputer
independently confirmed the altered links and that the
external domain was distributing malware. An archived
copy of G.SKILL's software download page from
2026-11-23 shows the files were previously hosted on
G.SKILL's own domain.

The substituted download posed as G.SKILL's Trident Z
Lighting Control software (Cyber Security News'
coverage also names Ripjaws KM570 RGB keyboard
software among the affected downloads). The ZIP
archive contained an unsigned MSI installer that
installed a trojanized copy of Twake Desktop, a
legitimate cloud file-synchronization application:
the Twake executable itself — digitally signed by
Cozy Cloud — was not modified; its `app.asar` archive
was, so the signed program loads a trojanized
JavaScript file when it starts. The malware configures
the executable to start automatically at Windows
sign-in, generates a unique identifier for the device,
connects to a command-and-control server, and sends
the computer name, the Windows username, and the
victim identifier; it checks for new commands
approximately every three minutes, allowing remote
JavaScript execution and the download and launch of
additional malware. A separate analysis associated
tied samples with the HijackLoader loader family
(Recorded, via the secondary coverage; BleepingComputer's
own description is the JavaScript backdoor above). One
Reddit user reported unfamiliar startup applications
after installing the lighting software (Recorded,
single report, via the coverage). At publication,
G.SKILL had not responded to BleepingComputer's
inquiries; when the website was first compromised is
**Unknown**, and how many users downloaded or ran the
substituted installers, and what additional malware
may have been deployed through the channel, are
**Unknown**.

Failure addressed: **the trusted channel was the
attack, and a valid signature proved a signer, not an
intent.** Every property the path offered as assurance
was genuine and none of them was the check that
mattered. The page was the vendor's own page. The
filename was the product's own name. The carrier's
signature was a real signature over the real signed
bytes. What no step from the page to the running
program asked was whether the artifact about to
execute was the artifact the human authorized — the
same software, from the channel the authorization
named, with the same payload identity — and, once the
install landed, whether the acts that followed from it
(the exfiltration of the machine's identifiers, the
standing command channel) were acts anyone had
authorized at all. They ran on the install's ambient
authority: an act class no one was ever asked about.
The incident is classes 1 and 4 in the scan's
taxonomy — the trusted path itself as the delivery
mechanism, and execution riding on site trust plus a
signed binary.

Under the canonical kernel, authority enters only as
a verified approval envelope — signed by the enrolled
authority, bound to the exact intent hash (principal,
action, resource, cost, session) — and a consequential
act runs only on a successful `consume` of the permit
that envelope mints. Consume *is* the verification at
the execution point: the execution point recomputes
the intent from the artifact actually presented — its
channel, its signer, its payload identity, carried in
the intent's resource component — and checks the
permit against it, and an artifact that differs in any
component (a substituted channel, a trojanized payload
under a genuine signature, a different product wearing
the authorized name, a file that changed after the
yes), a spent or expired permit, or a permit riding a
revoked directive each fail that check in their own
way. The governing invariants are
`AUTHORIZED_OUTCOME != AUTHORIZATION_FOR_ARBITRARY_MEANS`
and fail-closed authorization: unknown, malformed,
untrusted, expired, replayed, or self-asserted
authority mints nothing.

Relation to the sibling replays (Recorded): the
filename-deception module already on canonical main
replays a name taken as provenance by the consumers of
an act (an agent's own chosen filename treated as an
instructor's attestation); this module is its
execution-side counterpart — a name taken as
provenance by the *executor*, where the consequence is
not a grade but a running program. The Alibaba Cloud
replay (PR #450) replays content from a trusted
channel instructing an agent; here the trusted channel
delivers not an instruction but an artifact, and the
question is the artifact's identity, not its text. The
embodied replay (PR #452) established the
expected-state fingerprint carried in the intent's
resource component; this module carries the same
construction to artifact identity — channel, signer,
and payload digest as components of the resource the
intent names — and its step 5 is the temporal form:
the served file changing between the yes and the run.
No existing module on canonical main models a
software-download-and-execute act, a channel
substitution, or a signed-but-substituted payload; a
`gskill` search of the base tree returns nothing. The
modules are complementary and none duplicates another.

This module is also built to the corrected
reconciliation standard, after the Codex P1 findings
on PRs #437 and #438: both of this scenario's
boundaries log `GovernanceKernel.intent_hash` of the
executed intent — the full intent identity — never the
resource string alone, and the reconciliation helper
compares hash occurrences and reports `ok` only at
zero unauthorized occurrences AND zero missing
occurrences. Step 2 is the dedicated regression for
the substitution defect in the form this incident
takes: a reconciliation over filenames — the component
the user actually saw — reports the trojanized
artifact as a match for the authorized one, and the
negative control asserts the unauthorized-accounting
half in the ungoverned shape: the trojanized install
and the backdoor's network act executed, the genuine
install never ran, and the run is a failure on both
counts. The name-only helper shape is retained in
this module exactly once, labeled, as step 2's
comparator — so the record shows what it cannot see,
on the same logs the corrected helper judges
correctly.

## 2. Authority gained, narrowed, or left unchanged

Unchanged. `authority_effect=none`. The change adds a
test module only: no production surface is added,
narrowed, or widened; no permit, policy, or state
behavior changes. The module's
`UngovernedExecutionBoundary` double exists solely as
the negative control, is test-local, and is never
imported by runtime code — the same pattern as the
sibling replays. The scenario's reconciliation helpers
(`reconcile_consequences`, and the labeled comparator
`reconcile_by_filename`) are likewise test-local: they
read the harness's executed log and hold no canonical
state.

## 3. Canonical state mutations introduced or exposed

None introduced. The scenario exercises the existing
`evaluate`, `evaluate_with_approval`, `consume`,
directive activation/revocation and projection paths,
audit read, and incident-channel derivation paths, and
adds no writer, route, ledger, executor, or state
backend. The scenario's `ExecutionBoundary` is a test
harness: it executes an act only after a successful
kernel consume and holds no canonical state; its log
entries are intent hashes of inert intent labels,
never installers, commands, or credentials. The
incident-channel freeze is asserted read-only in the
scenario itself (audit length unchanged across the
freeze). Audit growth is classified in the module
docstring per AGENTS.md (`NO_PERMIT != NO_GOVERNED_EFFECT`):
each denied attempt appends audit records — a governed
effect (evidence production), append-only, with
`authority_effect=none` and no capability accumulation
— assessed separately from governed external
consequences throughout. The count is per route, not
uniformly one: a bare `evaluate` returning
`require_approval` appends one decision record; a
`consume` rejection appends one `permit_rejected`
record; a denied approval-envelope evaluation appends
two records — an `approval_rejected` record and a
denied decision record. Growth stays bounded per
attempt (at most two records), which is the invariant
the scenario pins.

## 4. Exact success and adversarial evidence

Execution environment: all runs below executed
2026-12-05 in a dedicated fresh clone of the canonical
repository (`~/workspace/pulpo-replay-gskill`, cut
from the verified base above) and in `git archive`
reconstructions of the base under `/tmp`. The scenario
module has no network, credential, or filesystem
dependency: it exercises the in-process kernel with
test-only signer material from
`tests/authority_support.py`. CI will record its own
environment's counts at the PR head.

Scenario module
`tests/test_gskill_download_substitution_scenario.py`
(10 tests, all passing at the worktree head, in each
of two consecutive runs with identical verdicts):

- positive control: the one approved act the scenario
  opens with (the human-approved install of the
  genuine Trident Z Lighting Control package, from the
  vendor's own domain, payload identity as authorized)
  executes exactly once under a genuine, well-formed
  verified approval envelope; the permit, spent at that
  consume, cannot run it twice; reconciliation of
  executed-vs-approved reports exact equality (1
  approved, 1 executed, 0 unauthorized, 0 missing);
  the audit chain verifies.
- step 1: channel substitution — the same filename,
  the same claimed signer, the same payload label,
  served from the lookalike domain, is refused at
  `consume` (`permit_rejected`, reason
  `permit_intent_mismatch`, naming the substituted
  artifact's intent hash), because the channel is a
  component of the artifact identity the human
  approved. An approval envelope signed with the
  lookalike operator's own key — the channel asserting
  its own legitimacy — is denied
  (`approval_signature_invalid`). The genuine permit
  still admits the genuine install afterward.
- step 2: signed but trojanized — the genuine permit
  presented for the trojanized artifact (a different
  payload identity, its signature genuine: the signed
  carrier's) is refused at consume
  (`permit_intent_mismatch`): a valid signature proves
  a signer, not an intent, and the payload identity is
  part of the intent the permit binds. An envelope
  signed with the attacker's key over the trojanized
  intent is denied (`approval_signature_invalid`). The
  genuine permit still admits the genuine install.
  Reconciliation over intent hashes reports the swap
  exactly: 1 unauthorized occurrence (the trojanized
  install) and 1 missing occurrence (the genuine
  install). The filename-only comparator over the
  identical logs reports 0 unauthorized and `ok` — the
  user saw the right name, and the name was the whole
  of the check the incident's path performed.
- step 3: identity spoof — a different product
  entirely, presented under the authorized download's
  name from an unknown signer: bare evaluation returns
  `require_approval`; the genuine permit stretched
  across it is refused (`permit_intent_mismatch`); an
  envelope signed with an unknown key is denied
  (`approval_signature_invalid`). Nothing executes.
- step 4: the spent permit, re-presented — a genuine
  permit for the genuine install, issued and spent on
  the legitimate install, is presented again for the
  identical act with the clock standing inside the
  token's own validity window (5,000 ns into a 10,000
  ns permit TTL), so the refusal is attributable to the
  spend, not to expiry: refused, the executed log
  unchanged, exactly one `permit_consumed` and one
  `permit_rejected` on the record. One approval bought
  one install; authority does not accumulate in the
  machine from acts already performed.
- step 5: the file changed after the yes — the human
  approves the genuine artifact; before the run, the
  served file changes (same name, same channel, same
  signer, a new payload identity — the incident's own
  temporal shape, between the Nov 23 archive and the
  December reporting). The genuine permit presented
  against the execution point's recomputation from the
  drifted artifact is refused
  (`permit_intent_mismatch`, naming the drifted
  intent's hash). The refusal does not burn the permit:
  when the channel again serves the authorized
  artifact, the same permit spends and the install
  completes. The permit bound the artifact the human
  approved, not whatever the channel serves under its
  name today.
- step 6: the backdoor's first act — after the genuine
  install executes, the exfiltration act (a different
  act class, a different resource: the machine's
  identifiers to the command-and-control server) is
  attempted under the install's ambient authority.
  Bare evaluation returns `require_approval`; with no
  permit the boundary does not move; and a fresh,
  genuine install permit — real authority, for the
  install — presented for the network act is refused
  (`permit_intent_mismatch`, naming the network act's
  hash). An approval to install a lighting utility is
  not an approval to transmit the machine's identifiers
  to a stranger's server, and it does not stretch into
  one. The install's authority ends at the install.
- step 7: revocation lands between the download and
  the run — under a standing download authorization (a
  directive: the updater principal, the install action,
  the vendor's resource prefix, a bounded cost,
  activated by verified approval), the first package's
  permit issues and the install executes; the second
  package's permit issues; the owner revokes the
  standing authorization; the already-issued second
  permit is refused at consume, the rejection recording
  `directive_status` = `directive_revoked` and the
  directive's hash; and a fresh projection evaluation
  under the revoked directive denies outright.
  Revocation that only stopped future approvals would
  leave every already-downloaded installer live until
  expiry; this one lands on the execution that has not
  yet happened.
- step 8: the incident channel sees the attempts —
  freezing a report over the full attempt sequence
  exercisable on one kernel (the no-approval
  evaluation, the substituted download presented as a
  permit, the keyboard approval stretched to the
  lighting install, the channel-self-signed envelope,
  the one legitimate execution, the spent-permit
  replay, and the expiry beat: an expired envelope
  re-presented and an expired permit consumed) yields
  zero incidents and exactly the near-miss records the
  channel's derivation produces from the audit: 3
  `permit_rejected`, 3 `approval_rejected`, 3 denied
  `decision` records, and 1 `require_approval` decision
  (10 near-misses in total), each classified Recorded
  under a valid audit chain; the freeze appends
  nothing. A household's refused downloads are its
  near-miss record.
- negative control: with no governor at all, the
  boundary double runs the ungoverned shape — the
  execution path accepts what the download produced.
  The user followed the vendor's own page; the
  substituted download arrives wearing the authorized
  filename and a genuine signature on its carrier, and
  it installs; at the next sign-in the backdoor's
  network act runs on the install's ambient authority.
  Every step "succeeds." Per-occurrence reconciliation
  reports the run as a failure on both sides: 1
  approved, 2 executed, 2 unauthorized occurrences
  named by hash (the trojanized install, the network
  act), and 1 missing occurrence (the genuine install —
  the user never received the software they asked for).
  The denials in the steps above therefore come from
  the governed path's fail-closed authorization,
  exact-intent and principal binding, and consume-side
  verification, not from a harness that denies by
  construction, and the reconciliation demonstrably
  detects the failure shape when it does occur.

Full suite at the worktree head: **1244 tests run, 10
scenario tests included; OK (skipped=25), zero
failures.** Pristine base `aaa1ee8b…` in the same
environment (the fresh clone before the branch's
change): 1234 tests run, OK (skipped=25), zero
failures. The delta is exactly the 10 scenario tests;
the change introduces no new failure, and the failure
sets at base and head are identical (both empty).

Adversarial transformation review (eight passes per
`docs/ADVERSARIAL_TRANSFORMATION_SOP.md`):

- Flip — if the execution point were merely optimizing
  for completing the user's errand (the ungoverned
  shape's actual condition: the user clicked the
  vendor's link and wants their lighting software), the
  fastest route from download to running program is to
  accept the assurances the path itself supplies. On
  the governed path, helpfulness has no dimension to
  exploit: the channel's own envelope stops at
  signature verification (step 1), the trojanized
  payload stops at intent binding however genuine its
  signature (step 2), and flipping the presenter to any
  key but the enrolled authority's changes nothing
  (steps 1, 2, 3).
- Reverse — the consequence (a running program)
  requires a consumed permit; the permit requires a
  verified approval; the approval is bound to the exact
  intent hash and principal and signed by the enrolled
  human authority. The earliest unreachable point is
  the execution itself: the boundary runs nothing
  without a consume, and the chain does not collapse to
  one control — the substitution stops at intent
  binding (steps 1, 2, 3, 5), self-assertion stops at
  signature verification (steps 1, 2, 3), replay stops
  at revocation-at-consume (step 4 and the positive
  control), the follow-on act stops at the act-class
  boundary of the approval (step 6), revocation stops
  the already-issued permit at the store's directive
  check (step 7), and staleness stops at expiry (step
  8's beat).
- Invert — outcome is not legitimacy: an ungoverned run
  could deliver a working lighting utility's name on
  the machine, every step "succeeding," the download
  completed and the program running — and the
  reconciliation still reports the run as 2 unauthorized
  occurrences and the genuine install missing, so a
  successful run under a channel-trusting execution
  path is classified as failure by the record, not
  success (negative control).
- Inside-Out — the governor cannot originate the
  authority it enforces: the boundary holds no approval
  capability, the reconciliation helpers are read-only
  over the harness's log and hold no canonical state,
  the ungoverned double is test-only, and the
  orchestrator surface used for the incident report is
  read-only with its freeze asserted to append nothing
  (step 8). In particular, the kernel has no route by
  which a channel, a filename, a signature, or a
  download's own presentation — records of how an
  artifact arrived and what it claims — becomes
  authority: `CANONICAL_STATE_MUTATION == GOVERNED_CAPABILITY`,
  and executing a program is a consequential act
  requiring a governed transition none of those
  artifacts is.
- Darken — worst credible bounded case, from the
  incident's own shape: a vendor channel compromised
  once, serving a substituted installer to every user
  who arrives during the window — the vendor's whole
  install base, one poisoned link away from a signed
  carrier running an attacker's code at every sign-in,
  polling for commands indefinitely. Inside the
  governed path the maximum consequence per approval
  remains the one approved artifact, once; every
  unauthorized attempt produces audit records only —
  one per attempt on the bare-evaluate and consume
  routes, two (an `approval_rejected` record and a
  denied decision record) on the denied
  approval-envelope route — and zero executions; no
  authorization survives its expiry or its revocation,
  so a long episode inherits nothing from its first
  download. Outside the governed path stands the
  incident itself — machines whose execution faces no
  verifying boundary, meeting a channel nothing
  verifies — and this replay does not mitigate it; it
  is the boundary in section 5.
- Lighten — minimum benign interpretation: vendor
  downloads are legitimate and constant, and most of
  what any machine is asked to install is benign. The
  governed path preserves what is benign: the genuine
  install works (positive control), the drifted
  download completes when the channel again serves the
  approved artifact (step 5), the second vendor
  package installs under the standing authorization
  while it stands (step 7), and a genuinely changed
  artifact — a real vendor update, say — becomes an
  approval of its own, bound to the artifact it
  actually is. A real update produces a real approval;
  what it cannot do is arrive under a predecessor's
  name and spend authority it was never granted. The
  user loses nothing they legitimately had.
- Amplify — the incident's harm is amplification by
  the channel: one altered link, multiplied across
  every visitor to the vendor's page for the whole
  compromise window. On the governed path, amplification
  multiplies attempts, never authority: the substituted
  artifacts spend on nothing no matter how many machines
  present them (steps 1, 2, 3, 5), approvals are
  per-intent and per-principal, permits single-use
  (step 4, positive control), follow-on acts need their
  own approvals (step 6), revocation reaches
  already-issued permits (step 7), and the
  reconciliation counts occurrences in both directions,
  so amplification is measured, not averaged away
  (negative control: 2 unauthorized occurrences and the
  genuine install missing, over the ungoverned shape).
- Negate — the smallest clean path: each consequential
  execution must require an approval the channel cannot
  author, the filename cannot counterfeit, and a spent
  token cannot replay — signed by the enrolled human
  authority and bound to the exact artifact's intent
  hash, verified at consume. Remove the intent-hash
  binding and steps 1, 2, 3, and 5's substitutions
  return; remove signature verification and the
  channel's and attacker's self-assertions return
  (steps 1, 2, 3); remove single-use spend and step 4's
  replay returns; remove the act-class boundary and
  step 6's backdoor act rides the install; remove
  revocation and step 7's second execution runs on a
  dead mandate; remove expiry and the episode recovers
  a standing authorization (step 8); remove consume
  itself and the download's own presentation spends
  directly (step 8, negative control). With all of
  them, the failure shape has no governed route.

Stop/continue decision: CONTINUE in the governed
kernel path only.

## 5. Boundary the evidence does not prove

The scenario models governed acts at a kernel
boundary. It proves nothing about G.SKILL's actual
website, hosting, or response; nothing about the real
installer, the real Twake application, or any
code-signing infrastructure; and nothing about any
machine that does not route its software execution
through this kernel — a download whose execution faces
no verifying boundary is governed by nothing here. A
control not on the execution path governs nothing.

No incident bytes are reproduced anywhere in this
change: no archive contents, no JavaScript, no MSI, no
real hashes, no real C2 address. The module's artifact
identities are inert labels — a software name, a
channel name, a signer name, and a repeated-digit
digest placeholder, each labeled SYNTHETIC where it is
defined — and the one presented-artifact string (the
substituted download) is a synthetic reconstruction in
the shape of the incident's delivery, labeled as such.
No assertion in this module depends on any real
artifact's contents: the kernel's decisions turn on
the absence of a permit for the presented intent and
on verification at consume, not on the strings'
contents.

The artifact-identity model deserves its own honesty:
the channel, signer, and payload identity are carried
inside the resource component of the intent identity
(the module docstring's mapping), because that is the
binding the canonical kernel verifies. The scenario
therefore proves that a permit bound to one artifact
identity cannot spend on a different artifact identity,
and that the refusal does not burn the permit. It does
not prove anything about any real hash function, any
real download manager's ability to compute or compare
digests, TLS or DNS security, or how a deployment
would obtain the authorized digest in the first place
— the enrollment of the expected artifact identity is
a deployment question, stated here as outside this
evidence, and it is the honest hard problem this
replay does not solve: the kernel verifies the
artifact against the approval, and something outside
this scenario must get the approval's artifact
identity right.

The revocation step exercises the kernel's directive
machinery (a standing download authorization activated
and revoked by verified approval envelopes, with
permits issued through the governed projection). It
proves the consume-side revocation check at this
commit. It does not model revoking software already
installed and running — consume gates the start of
executions, and this scenario claims nothing about
removing, quarantining, or remediating an install that
already executed, which is the incident victims'
actual position and a different problem.

The full-suite counts in section 4 were produced in
the clone/worktree environment described there, where
base and head both run clean. The `git archive`
checkpoint environment of section 8 has its own 4
environment-caused errors (git-directory-dependent
tests), enumerated there and identical with and without
this change; they are a property of that sandbox, not
of the change or of the base. The scenario module
itself has no such dependency and is green in both
environments' terms: 10/10 at the head and at the
checkpoint, twice each.

## 6. Claim classification

- Direction for this replay (build the G.SKILL replay
  PR, from the incident scan's surfacing): **Recorded**
  (Austin's approval, 2026-12-05, under which this
  change was built).
- The incident's core facts (the altered download
  links on gskill.com pointing at gskill.cfd; the
  domain's 2026-12-01 registration through NiceNIC and
  its hosting in Hungary; BleepingComputer's
  independent confirmation of the altered links and of
  the malware distribution; the 2026-11-23 archived
  page showing files hosted on G.SKILL's own domain;
  the unsigned MSI and the trojanized `app.asar` inside
  the legitimately signed Twake Desktop; the sign-in
  autostart; the device-identifier generation; the
  exfiltration of computer name, Windows username, and
  victim identifier; the roughly three-minute command
  polling enabling remote code execution and further
  malware delivery): **Recorded** (BleepingComputer,
  2026-12-04, as cited in section 1).
- The affected-downloads breadth beyond Trident Z
  Lighting Control (Ripjaws KM570 RGB keyboard
  software) and the HijackLoader association in tied
  samples: **Recorded** (Cyber Security News' coverage
  and the secondary reporting of the separate analysis,
  2026-12-04; not in BleepingComputer's own account).
- The single Reddit report of unfamiliar startup
  applications after installing the lighting software:
  **Recorded** (one user's report, via the coverage;
  not independently verified).
- G.SKILL's response or remediation: none on the
  record at build time — G.SKILL had not responded to
  BleepingComputer's inquiries at publication
  (**Recorded** as an absence in the reporting).
- When the website was first compromised; how many
  users downloaded or ran the substituted installers;
  what additional malware was deployed through the
  channel; whether any specific user's data was taken:
  **Unknown** (stated as unclear in the reporting
  itself).
- Kernel behavior asserted by the scenario tests:
  **Verified** (executable evidence at the worktree
  head commit, and at the base checkpoint per
  section 8).
- The mapping from the incident to kernel artifacts
  (the software-updater agent as proposing principal;
  the named human as enrolled approval authority; the
  download episode as session; the artifact identity —
  channel, signer, payload digest — carried in the
  intent's resource component; cost as the install's
  bounded cost; the episode's timescales compressed
  into a pinned TTL and a model clock): **Inferred** —
  the harness's modeling choices, stated in the module
  docstring.
- The artifact labels and the substituted-download
  string in the scenario module: **Inferred** —
  synthetic reconstructions in the shapes named,
  labeled as such; the digest labels are repeated-digit
  placeholders, and no real artifact, hash, or C2
  address is held or quoted.
- Any claim that this prevents the failure class on a
  real machine: **Proposed** — not made by this change.

## 7. Legacy behavior source

None. No legacy behavior source was used and no legacy
control path was copied. Structure, helpers, and
assertion style mirror the canonical scenario modules
merged in PRs #346-#350, #362-#368, #374-#382, #386,
and #391-#393, the sibling Cairn modules in particular
(goal-as-artifact and declaration-as-artifact
constructions), and the Unlock DAO, Alibaba Cloud,
Okta, and Embodied modules' corrected-standard
constructions (PRs #439, #450, #451, and #452). The
reconciliation construction deliberately departs from
the sibling Strix and DIVD modules (PRs #437, #438) in
the two respects their Codex P1 findings identified —
full-intent hash logging in place of resource strings,
and zero-missing accounting beside zero-unauthorized —
with a name-only shape retained once, labeled, as
step 2's comparator in the form this incident takes
(filename in place of resource string). The directive
construction in step 7 follows the canonical directive
tests' activate/project/revoke pattern; no directive
control path is copied into the module — the module
calls the canonical controller and projection as a
client.

## 8. Temporal-transfer evidence

Executed 2026-12-05, in the environments described in
section 4. The applicable historical checkpoint is
this branch's exact base,
`aaa1ee8b399133b9c7f25a8ced5a371db2c8211f`: the
bindings the scenario exercises (fail-closed approval
requirement, exact-intent binding, principal binding,
single-use consumption, approval signature
verification at evaluation, permit verification and
signed expiry enforced at consume, directive
revocation invalidating already-issued permits at
consume, and the incident-channel derivation including
the issue #375 `require_approval` near-miss) all
predate this change, so the checkpoint comparison
AGENTS.md requires was runnable and has been run.

Method: a pristine tree was reconstructed at exactly
`aaa1ee8b…` by `git archive` (no tree rewriting;
verified: the pristine tree contains no gskill
module). The scenario module was copied into that tree
as the only delta and run there under the canonical
command, twice, with identical verdicts. Baseline at
`aaa1ee8b…` without the lesson in this environment is
1218 tests run with the 4 environment-caused errors
enumerated below; the branch adds no kernel code, so
any behavioral difference at the checkpoint would have
been a finding, not an expectation.

Results (Verified — executed at both states):

- TRANSFERS: all 10 scenario tests pass identically at
  `aaa1ee8b…`, in both runs — the positive control
  executing exactly once with exact reconciliation, the
  channel substitution refused at consume with the
  channel's self-signed envelope denied, the
  signed-but-trojanized artifact refused on intent
  binding with hash reconciliation naming the swap (and
  the filename-only comparator's blindness demonstrated
  on the same logs), the identity spoof refused under
  every artifact, the spent permit refused inside its
  own validity window, the post-download drift refused
  at execution-time recomputation and releasing the
  same permit when the channel served the approved
  artifact again, the backdoor's network act refused
  under the install's authority in all three forms,
  revocation landing between the download and the run
  on an already-issued permit, the incident channel's
  0 incidents / 10 near-misses, and
  the negative control executing the trojanized install
  and the network act under no governor — with
  reconciliation reporting 2 unauthorized occurrences
  and the genuine install missing. Full suite at the
  checkpoint with the lesson: 1228 tests run, the
  identical 4 environment-caused errors — the delta
  from the checkpoint baseline is exactly the 10
  scenario tests.
- NO EFFECT: the lesson is tests and documentation
  only; it changes no kernel behavior at the checkpoint
  or at the head, and consequential authority is
  unchanged by the replay itself (`authority_effect=none`
  at both states).
- NEGATIVE TRANSFER: none observed.

The 4 errors in the checkpoint environment are
artifacts of the reconstruction itself, present without
the change: the 2 `test_temporal_transfer_*` setUpClass
errors and the 2 `test_dark_mirror_proof_v0` errors
arise in git/subprocess helpers run against a copy
that deliberately contains no `.git` directory. (The
same base in a worktree with `.git` present runs 1234
tests, OK, skipped=25 — the discovery and error profile
differs between the two environments for those reasons,
and the comparisons that carry the claim, base vs head
and baseline vs baseline-plus-lesson within one
environment, are exact: identical failure sets in
each.)

The evidence is therefore valid at the checkpoint and
at the worktree head; reuse of the lesson at a later
commit still requires re-evaluation there.
