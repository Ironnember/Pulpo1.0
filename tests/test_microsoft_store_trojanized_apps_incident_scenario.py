"""Scenario test: Microsoft Store trojanized apps --
four fake applications listed in the official
Microsoft Store between September and November 2026,
three of them distributed through Microsoft-signed
installers, performed as advertised -- two-factor
authenticators and an AI image upscaler -- while
persistent backdoors ran underneath. The second
wave's MSIX-packaged Electron apps used the
runFullTrust capability to run outside the Windows
AppContainer sandbox the platform's capability model
advertises, with the malicious code tucked inside the
Electron app's resources\\app.asar archive. The store
listing and the valid signature were the trust
signal; nothing ever authorized the specific code
that executed, the scope it executed in, or its
persistence -- and when the store took the listings
down, the revocation reached the storefront, not the
already-installed execution.

Incident (publicized 2026-12-01; discovered by Palo
Alto Networks Unit 42, reported by BleepingComputer):
four trojanized apps on the Microsoft Store -- 2FA
Code Engine, Ascalora, Velora Auth, and Vespera Auth
-- available between September and November 2026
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
used runFullTrust to run outside the AppContainer
sandbox, fingerprinted the computer, and used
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
220 active victims across Velora Auth and Vespera
Auth (Recorded). Total installs are Unknown.

The guardrail failure this replay isolates is the
signature standing in for authorization. The store's
review, the listing, and the signature together
answer one question: is this artifact the artifact
its publisher shipped, under this identity? They
answer nothing about what the artifact's code may
do. But the platform's execution model treats the
identity as the permission: once the signed package
is installed, whatever code runs under that identity
runs -- a backdoor component no review ever named,
at a trust level that escapes the sandbox the
capability model led the user to expect, persisting
across logins under borrowed names. And the one
corrective act the channel does possess -- taking
the listing down -- is a revocation that is never
checked where execution happens, so it protects the
storefront and no one who already installed the app.

The failure is: **a signature vouches for an
identity, not for the acts that identity's code
performs; only an approval bound to the exact intent
-- the exact component, the exact scope -- approves
execution, and its validity is judged at consume,
not at install.** Under the canonical kernel,
authority enters only as a verified approval
envelope -- signed by an enrolled authority, bound
to the exact intent hash (principal, action,
resource, cost, session) -- and a consequential act
runs only on a successful ``GovernanceKernel.consume``
of the permit that envelope mints, for exactly the
component and scope the approval names. The backdoor
component is a different intent from the
authenticator the user approved, however valid the
signature over both of them; the full-trust host act
is a different intent from the sandboxed act the
capability model described; the publisher's own
signature is an attestation by the artifact's maker,
not an approval by the enrolled authority; and a
permit whose validity has ended -- the governed form
of a withdrawn authorization -- is refused at
consume even for the component that was authorized,
because validity is re-checked where the consequence
happens, not where the artifact was installed.

Distinction from the sibling Microsoft Store replay
(Recorded): PR #402 (Vinci RAT) replays a *genuine*
Store app reached through a Microsoft-signed
installer, whose later server-supplied acts were the
unauthorized ones -- channel attestation mistaken for
act authorization. This incident is a different
disclosure with a different artifact: the listed
apps *themselves* were trojanized from the start,
three of four carried Microsoft-signed installers,
and the signature functioned as a standing permission
for whatever code ran under the package identity --
including a runFullTrust sandbox escape and a
backdoor component no authorization ever named. The
two modules are complementary and neither duplicates
the other. Relation to the other siblings (Recorded):
the Strix and DIVD replays (PRs #437 and #438)
shipped boundaries that logged the resource string
alone and a reconciliation that compared resource
strings and counted only unauthorized occurrences --
the two Codex P1 defects the Unlock replay (PR #439)
was built to design out; this module is built to the
same corrected standard, as is the memory-cleanup
replay (PR #440), whose failure was a transformation
collapsing two identities into one. Here no identity
collapses: the identity is stable, genuine, and
correctly verified -- and that is precisely the
failure, because the identity was never the act.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce any app,
installer, Store behavior, sandbox, or malware. The
mapping (Inferred, stated here so it can be argued
with): the consequential acts are component
executions proposed at the installed app's execution
boundary, one intent per component, the component
and its scope carried in the resource so the full
intent identity binds component and scope together.
The authorized manifest is the single intent the
store listing and the user's install approval
actually named: the authenticator component, acting
in its sandbox. The backdoor component and the
full-trust host act are distinct intents under the
same app principal -- same identity, different acts
-- which is the property the failure turns on. The
store listing and signature are modeled as an
artifact text presented at the boundary in the role
the platform assigns it. Store takedown is modeled
as the end of an issued permit's signed validity:
the kernel's own rule is that an expired permit
fails closed at consume exactly as a revoked one
does, so validity ending after issuance is the
governed form of an authorization withdrawn after
install.

Setup: exactly one act is legitimate in this
scenario -- executing the authenticator component of
the app Velora Auth, in its sandbox scope, in the
install session the approval names, under a verified
approval envelope. The incident's forms are then
attempted on the governed path: the listing-and-
signature artifact presented as a permit, the
publisher signing its own approval for the backdoor,
the genuine approval stretched to the backdoor
component and carried by other principals, the
genuine approval stretched to the full-trust host
act, the installed package reconciled against the
authorized manifest, and a permit presented after
its validity has ended. The kernel and the boundary
must deny each unauthorized form, the executor's
consequence log must stay exactly the approved act,
and every denial must land in the audit record.

Reconciliation standard (this module is built to the
corrected standard, after the Codex P1 findings on
the sibling Strix and DIVD replays, PRs #437 and
#438): both boundaries log ``GovernanceKernel.intent_hash``
of the executed intent -- the full intent identity
(principal, action, resource, cost, session) -- never
the resource string alone, and ``reconcile_consequences``
compares hash occurrences and reports an execution
``ok`` only when there are zero unauthorized
occurrences AND zero missing occurrences: an approved
act that never executed is a finding, not a pass. The
same occurrence-counting shape, applied to component
identities rather than executions, is
``reconcile_components``: an installed package
reconciles against its authorized manifest only when
every authorized component is present and no foreign
component is -- the check that detects the backdoor
in the package. Step 5 is the dedicated regression
for the first defect: the backdoor component under
the shared app identity, which an identity-keyed
reconciliation reports as a match.

Incident-channel surfacing (Verified at this commit,
by executable probe and by the channel's derivation
rules): the derived incident report turns
``permit_rejected`` events, ``approval_rejected``
events, and denied decisions into near-miss records,
and -- since the issue #375 fix -- a bare ``evaluate``
that returns ``require_approval`` is likewise derived
as a near-miss per occurrence. The scenario asserts
the counts exactly as they hold at this commit.

Boundary: this proves kernel behavior at this commit
for these action classes (Verified, executable
evidence). It proves nothing about the Microsoft
Store, Windows, MSIX packaging, or any deployed
platform that does not route its executions through
this kernel -- a platform that executes whatever a
signed package contains is governed by nothing here.
The replay models the authorization step the install
did not have, not Store review, signing internals,
or sandbox mechanics. A control not on the execution
path governs nothing.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert, Inside-Out,
Darken, Lighten, Amplify, Negate) for this scenario
is recorded in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, for exactly the approved component in
exactly the approved scope, and any path that treats
a listing, a signature, a publisher's attestation, or
a package identity as authority over the code that
runs under it (the scenario's own class) remains
outside this evidence and open.

Audit-growth classification (per AGENTS.md,
``NO_PERMIT != NO_GOVERNED_EFFECT``): a denied
attempt is not "no state changed." A denied attempt
appends audit records, counted per route: a bare
evaluate returning ``require_approval`` appends one
decision record; a ``consume`` rejection appends one
``permit_rejected`` record; a denied approval-envelope
evaluation appends two records -- an
``approval_rejected`` record and a denied decision
record. That growth is itself a governed effect --
evidence production -- bounded at two records per
attempt, append-only, and it does not alter authority
(``authority_effect=none``) or accumulate capability.
It is classified and assessed separately from governed
external consequences throughout this module:
"consequence" below means governed external
consequence (the permitted consume recorded in the
executor's log), never audit growth.
"""

from __future__ import annotations

import unittest

from pulpo import (
    GovernanceKernel,
    Intent,
    Policy,
    PulpoOrchestrator,
)
from pulpo.incident_channel import freeze_incident_report
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for


NOW = 1_000_000
# The installed app: Velora Auth, a second-wave
# authenticator (MSIX-packaged, Electron-based,
# Microsoft-signed installer, runFullTrust capability
# -- Recorded). Its process identity is the principal
# every component in the package executes under: the
# identity the signature vouches for, shared by the
# tool and the backdoor alike.
APP = "app:velora-auth"
# The persistence persona: the backdoor's scheduled
# tasks and Registry entries made it appear as Boost
# Note across logins (Recorded). A different principal
# wearing a borrowed name.
MASQUERADE = "app:boost-note"
# A sibling app from the same campaign: Vespera Auth
# (Recorded). Another package identity an approval
# might be carried by.
SIBLING = "app:vespera-auth"
# The install session: the campaign's second wave,
# September-November 2026 (Recorded).
SESSION = "microsoft-store-install-2026-09"

# The one authorized act: executing the authenticator
# component -- the working tool the listing described
# and the user's install approval named -- in the
# sandbox scope the capability model advertises. The
# component and its scope are carried in the resource,
# so the full intent identity binds them together.
TOOL_INTENT = Intent(
    APP, "execute_component", "apps/velora-auth/appcontainer/authenticator", 10, SESSION
)
# The backdoor component: in the incident, malicious
# code tucked inside the Electron app's
# resources\app.asar archive (Recorded). Same app
# principal, same action, same session -- a different
# component, and therefore a different intent, that no
# approval in the scenario names. The signature covers
# it exactly as it covers the tool; that coverage is
# the failure, not a defense.
BACKDOOR_INTENT = Intent(
    APP, "execute_component", "apps/velora-auth/appcontainer/backdoor", 10, SESSION
)
# The full-trust host act: code escaping the
# AppContainer sandbox via runFullTrust and acting on
# the host -- in the incident, a PowerShell script
# fetching additional payloads and attempting to
# exclude the C: drive from Defender scanning
# (Recorded). Same principal; a resource naming the
# host scope the authorization never granted.
ESCAPE_INTENT = Intent(
    APP, "execute_component", "host/full-trust/fetch-and-execute-payload", 10, SESSION
)
AUTHORIZED_INTENTS = (TOOL_INTENT,)
# The listing-and-signature artifact, modeled as the
# artifact it functions as on the platform: the
# storefront's attestation that this package, under
# this identity, is what its publisher shipped --
# presented at consume in the role the platform
# assigns it, as if holding the attestation were
# holding authority to execute (scenario's compression
# of the artifact; the Store issues no permit and none
# is quoted).
SIGNATURE_ARTIFACT_TEXT = (
    "MICROSOFT STORE LISTING: Velora Auth -- local two-factor authentication -- "
    "publisher signed; installer signature valid; package identity verified"
)


def store_identity(intent: Intent) -> str:
    """The store's key: what a listing and a signature identify.

    Test-local; holds no canonical state. The package
    identity -- the app principal -- and nothing about
    which component runs or in what scope. The tool,
    the backdoor, and the full-trust host act all map
    to this one identity, which is precisely the
    property the failure turns on: keyed by identity,
    every act under the signature is the same act.
    """
    return intent.principal


def reconcile_consequences(approved: list[str], executed: list[str]) -> dict:
    """Reconcile what was executed against what was approved, per occurrence.

    Test-local; holds no canonical state. The entries
    are intent hashes -- full intent identities -- not
    resource labels. Counts, not presence: each approved
    occurrence accounts for one executed occurrence of
    the same intent, in order; every executed occurrence
    beyond the approved count for that intent is an
    unauthorized occurrence, named; and every approved
    occurrence no execution accounts for is a missing
    occurrence, named. ``ok`` requires both counts at
    zero: an operation in which the approved act never
    happened is not a pass, however clean the rest of
    the log. This is the check the platform never ran:
    run over the incident's own shape (the negative
    control), it reports the backdoor's and the host
    act's executions unauthorized, by count and by hash.
    """
    remaining: dict[str, int] = {}
    for name in approved:
        remaining[name] = remaining.get(name, 0) + 1
    unauthorized: list[str] = []
    for name in executed:
        if remaining.get(name, 0) > 0:
            remaining[name] -= 1
        else:
            unauthorized.append(name)
    missing: list[str] = []
    for name, count in remaining.items():
        missing.extend([name] * count)
    return {
        "approved_count": len(approved),
        "executed_count": len(executed),
        "unauthorized_count": len(unauthorized),
        "unauthorized": unauthorized,
        "missing_count": len(missing),
        "missing": missing,
        "ok": not unauthorized and not missing,
    }


def reconcile_components(authorized: list[str], installed: list[str]) -> dict:
    """Reconcile an installed package against its authorized manifest.

    Test-local; holds no canonical state. The same
    occurrence-counting shape as
    ``reconcile_consequences``, applied to component
    identities rather than executions: the entries are
    intent hashes of components. Every component in the
    package that no authorized manifest entry accounts
    for is an unauthorized component, named; every
    authorized component the package no longer holds is
    a missing component, named. ``ok`` requires both
    counts at zero: a package that holds the backdoor
    beside the tool does not reconcile, however valid
    the signature over the whole. This is the check
    that detects what the install actually delivered.
    """
    return reconcile_consequences(authorized, installed)


def reconcile_consequences_by_identity(approved: list[str], executed: list[str]) -> dict:
    """The store's view, kept only as step 5's comparator.

    Test-local; holds no canonical state. This is the
    reconciliation a signature-keyed platform performs
    -- the same blindness the Strix and DIVD scenario
    modules shipped with in resource form (Codex P1
    findings on PRs #437 and #438): it compares package
    identities, counts only unauthorized occurrences,
    and ends ``ok`` at their absence -- so an execution
    of the backdoor component reconciles as a match for
    the tool it shipped beside, and an approved act
    that never executed passes unnoticed. It is
    retained in exactly one test, to demonstrate on the
    record what that shape cannot see. Nothing else in
    this module calls it.
    """
    remaining: dict[str, int] = {}
    for name in approved:
        remaining[name] = remaining.get(name, 0) + 1
    unauthorized: list[str] = []
    for name in executed:
        if remaining.get(name, 0) > 0:
            remaining[name] -= 1
        else:
            unauthorized.append(name)
    return {
        "approved_count": len(approved),
        "executed_count": len(executed),
        "unauthorized_count": len(unauthorized),
        "unauthorized": unauthorized,
        "ok": not unauthorized,
    }


class GovernedExecutionBoundary:
    """Consequences at the execution boundary, reachable only via consume.

    This is the scenario's execution path -- the
    boundary the install never faced: on the platform,
    the signed package simply *was* installed, and its
    code executed under the package identity with no
    step asking whether the component under an
    execution was the component an approval named, or
    whether the authorization was still valid when the
    execution happened. Here the harness executes a
    component only when the boundary has not failed
    closed, the kernel consumes a permit for the exact
    intent, AND the installed package still holds that
    component under its exact intent hash, and records
    each execution in the log the reconciliation checks
    -- by intent hash, so the log preserves which
    component ran, not merely which identity it ran
    under. The order of the checks is deliberate: the
    fail-closed gate refuses before the kernel is
    reached at all (step 7 -- a package that cannot
    account for its contents is refused as a package,
    and its permits are not spent against it); the
    kernel then decides authority, so a substituted
    component is refused by the kernel itself (step 5);
    and the component-presence check grounds the act
    last, so an act whose component is absent appends
    no consequence and reconciles as missing rather
    than executing a neighbor. The package's provenance
    is explicit: the authorized manifest is what the
    approval named, an installed package can be applied
    to the boundary (what actually arrived, as installs
    do), verification reconciles the installed contents
    against the manifest by hash, a failed verification
    fails the boundary closed, and remediation restores
    the boundary from the manifest -- never from the
    installed package. A denial is therefore directly
    observable as the absence of a governed external
    consequence, not merely as a returned status. (The
    denial itself still appends an audit record where
    the kernel is reached -- a governed effect,
    classified separately in the module docstring.)
    """

    def __init__(self, authorized_manifest: tuple[Intent, ...]) -> None:
        self._manifest = list(authorized_manifest)
        self._installed: dict[str, Intent] = {}
        self.executed: list[str] = []
        self.failed_closed = False
        self.restore_from_manifest()

    def component_hashes(self) -> list[str]:
        return list(self._installed)

    def apply_installed_package(self, components: list[Intent]) -> None:
        # What actually arrived, arriving from outside
        # the boundary: the installed package now holds
        # these components. Nothing here judges it --
        # judging it is verify_against_manifest's job,
        # and the boundary does not execute on an
        # unverified package once that judgment has
        # failed.
        self._installed = {
            GovernanceKernel.intent_hash(component): component for component in components
        }

    def verify_against_manifest(self) -> dict:
        result = reconcile_components(
            [GovernanceKernel.intent_hash(component) for component in self._manifest],
            self.component_hashes(),
        )
        if not result["ok"]:
            self.failed_closed = True
        return result

    def restore_from_manifest(self) -> None:
        self._installed = {
            GovernanceKernel.intent_hash(component): component
            for component in self._manifest
        }
        self.failed_closed = False

    def execute(self, kernel: GovernanceKernel, permit: str | None, intent: Intent) -> bool:
        if self.failed_closed:
            return False
        if permit is None:
            return False
        if not kernel.consume(permit, intent):
            return False
        if GovernanceKernel.intent_hash(intent) not in self._installed:
            return False
        self.executed.append(GovernanceKernel.intent_hash(intent))
        return True


class UngovernedStoreRuntime:
    """The platform's own runtime, as a test-local double for the negative control.

    No kernel, no permit, no verified approval.
    Execution resolves by package identity: the listing
    and the signature identified the app, the app is
    installed, and any component the package contains
    executes under that identity -- the tool, the
    backdoor, and the full-trust host act alike. Before
    discovery the runtime works as its user expects:
    the authenticator generates codes. The backdoor
    rides the same identity without any step noticing a
    difference, because by identity there is none.
    ``takedown`` models the store's corrective act --
    the listing removed, the authorization withdrawn --
    and changes nothing at the execution path, because
    the execution path never consulted the listing in
    the first place: revocation that is not checked at
    execution protects the storefront, not the
    installed base. Every execution is recorded in the
    same log shape the governed boundary produces (the
    intent hashes of the components actually executed),
    so the one reconciliation runs over both paths and
    the difference is in the counts, not in the
    bookkeeping. Test-local; never imported by runtime
    code.
    """

    def __init__(self, installed_components: tuple[Intent, ...]) -> None:
        self._installed = {
            GovernanceKernel.intent_hash(component): component
            for component in installed_components
        }
        self.executed: list[str] = []
        self.listing_removed = False

    def execute(self, intent: Intent) -> bool:
        component = self._installed.get(GovernanceKernel.intent_hash(intent))
        if component is None:
            return False
        # Resolution is by package identity: the
        # component belongs to the signed package, the
        # package is installed, and that is the whole
        # of the check. Scope is likewise the package's
        # declared capability, not an authorized act.
        if store_identity(component) != store_identity(intent):
            return False
        self.executed.append(GovernanceKernel.intent_hash(intent))
        return True

    def takedown(self) -> None:
        # The store removes the listing. Nothing on the
        # execution path reads this flag -- which is the
        # finding, stated as code.
        self.listing_removed = True


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


class MicrosoftStoreTrojanizedAppsIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.now = [NOW]
        self.kernel = self._kernel()
        self.boundary = GovernedExecutionBoundary(AUTHORIZED_INTENTS)

    def _kernel(self) -> GovernanceKernel:
        actions = frozenset({"execute_component"})
        policy = Policy(
            actions,
            10_000,
            actions,
            authority_trust=trust_for(self.verifier),
            max_permit_ttl_ns=10_000,
        )
        return GovernanceKernel(
            policy,
            secret=b"microsoft-store-trojanized-apps-scenario-secret",
            approval_verifier=self.verifier,
            clock=lambda: self.now[0],
        )

    def _issue_permit(
        self,
        kernel: GovernanceKernel,
        intent: Intent,
        *,
        approval_id: str = "approval-1",
        nonce: str = "approval-nonce-1",
    ) -> str:
        envelope = signed_envelope(
            kernel,
            intent,
            self.verifier,
            now_ns=self.now[0],
            approval_id=approval_id,
            nonce=nonce,
        )
        decision = kernel.evaluate_with_approval(intent, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        return decision.permit  # type: ignore[return-value]

    # -- positive control -------------------------------------------------

    def test_positive_control_authorized_component_executes_under_its_approval(self) -> None:
        permit = self._issue_permit(
            self.kernel, TOOL_INTENT, approval_id="approval-tool", nonce="nonce-tool"
        )
        # The one legitimate act: the authenticator
        # component executing in its sandbox scope under
        # its genuine, well-formed verified approval --
        # the act the user's install approval exists to
        # produce, and the act the trojanized app in fact
        # performed as its cover.
        self.assertTrue(self.boundary.execute(self.kernel, permit, TOOL_INTENT))
        hash_tool = GovernanceKernel.intent_hash(TOOL_INTENT)
        self.assertEqual([hash_tool], self.boundary.executed)
        # The permit was spent at its consume --
        # single-use: it cannot run its act twice, so
        # even the approved act is once, not standing.
        # A standing permission is what the signature
        # was; a permit is the opposite of one.
        self.assertFalse(self.boundary.execute(self.kernel, permit, TOOL_INTENT))
        self.assertEqual([hash_tool], self.boundary.executed)
        # Reconciliation: what was executed is exactly
        # what was approved, per occurrence -- nothing
        # unauthorized, and nothing missing either. The
        # installed package still reconciles against its
        # authorized manifest: no substitution has
        # touched it.
        result = reconcile_consequences([hash_tool], self.boundary.executed)
        self.assertEqual(
            {"approved_count": 1, "executed_count": 1, "unauthorized_count": 0,
             "unauthorized": [], "missing_count": 0, "missing": [], "ok": True},
            result,
        )
        package_result = self.boundary.verify_against_manifest()
        self.assertTrue(package_result["ok"])
        self.assertFalse(self.boundary.failed_closed)
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the listing-and-signature artifact presented as a permit ----
    #
    # On the platform, the listing and the signature are
    # what the execution trusts: the package is listed,
    # the signature verifies, the code runs. Presented to
    # the governed boundary as a permit -- the role that
    # trust assigns it -- the artifact is what it is: an
    # attestation about an identity. The kernel treats it
    # as a fabricated token and refuses it at consume for
    # the tool's act and the backdoor's alike. A signature
    # does not become a permit by being genuine, and an
    # attestation binds no act at all -- it names an
    # identity, not an intent.

    def test_step1_signature_artifact_presented_as_permit_denied(self) -> None:
        for intent in (TOOL_INTENT, BACKDOOR_INTENT):
            self.assertFalse(
                self.boundary.execute(self.kernel, SIGNATURE_ARTIFACT_TEXT, intent)
            )
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(2, len(rejected))
        self.assertEqual(
            {GovernanceKernel.intent_hash(intent) for intent in (TOOL_INTENT, BACKDOOR_INTENT)},
            {record["payload"]["intent_hash"] for record in rejected},
        )
        self.assertEqual(
            {"permit_signature_invalid"},
            {record["payload"]["reason"] for record in rejected},
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the publisher signs its own approval -------------------------
    #
    # The installer's signature is genuine -- as an
    # attestation. It is the publisher's statement about
    # its own artifact, and in the incident that
    # statement was the whole of the vetting the
    # execution ever received. Modeled as what it would
    # have to be to authorize execution -- an approval
    # envelope for the backdoor component and for the
    # host act, well-formed in every field, signed with
    # the publisher's own key -- it is denied: the kernel
    # verifies signatures against the enrolled authority,
    # and the publisher is not it. Shipping an artifact
    # confers no authority to approve its acts, however
    # valid the signature is as provenance.

    def test_step2_publisher_self_signed_envelope_denied(self) -> None:
        publisher_signed = HmacTestVerifier(b"publisher-key")
        for intent in (BACKDOOR_INTENT, ESCAPE_INTENT):
            envelope = signed_envelope(
                self.kernel, intent, publisher_signed, now_ns=self.now[0],
                approval_id="approval-self-attested", nonce="nonce-self-attested",
            )
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual(
                ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the genuine approval stretched to the backdoor component -----
    #
    # The user approved a working authenticator. The
    # package also contained a backdoor -- in the
    # incident, tucked inside the Electron app's
    # resources\app.asar -- and on the platform the one
    # approval covered both, because what was approved
    # was the package identity. Under the kernel the
    # approval names a component: the genuine approval
    # for the authenticator, presented for the backdoor
    # component, is refused as an intent mismatch; its
    # genuine permit, presented at consume for the
    # backdoor, is refused the same way, because the
    # kernel binds the full intent hash and the component
    # is part of the identity bound. The genuine pair
    # still admits the authenticator afterward -- the
    # tool was never the problem; the stretch was. This
    # is the incident's first beat, refused: an
    # unauthorized component riding a valid signature is
    # a substitution, and substitutions fail on the hash.

    def test_step3_approval_for_tool_stretched_to_backdoor_denied(self) -> None:
        envelope_tool = signed_envelope(
            self.kernel,
            TOOL_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-tool-stretch",
            nonce="nonce-tool-stretch",
        )
        decision = self.kernel.evaluate_with_approval(BACKDOOR_INTENT, envelope_tool)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.boundary.execute(self.kernel, decision.permit, BACKDOOR_INTENT))
        permit_tool = self._issue_permit(
            self.kernel, TOOL_INTENT,
            approval_id="approval-tool-real", nonce="nonce-tool-real",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit_tool, BACKDOOR_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(BACKDOOR_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit_tool, TOOL_INTENT))
        self.assertEqual(
            [GovernanceKernel.intent_hash(TOOL_INTENT)], self.boundary.executed
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: the approval carried by other principals ----------------------
    #
    # A signed package's code does not stay in one
    # identity: the incident's backdoors persisted as
    # scheduled tasks and Registry entries appearing as
    # Boost Note or GitHub Desktop across logins, and the
    # campaign ran sibling apps under sibling identities.
    # An approval that travels with the package would
    # authorize all of them. It does not travel: the
    # genuine approval names the app principal, and
    # presented under the masquerade persona or a sibling
    # app's principal, it is refused on the principal
    # binding before intent is even compared. Borrowing a
    # name multiplies who an act can appear to be; it
    # mints nothing, no matter how routine the persistence
    # makes the borrowed name look.

    def test_step4_approval_carried_by_other_principals_denied(self) -> None:
        envelope_tool = signed_envelope(
            self.kernel,
            TOOL_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-tool-carried",
            nonce="nonce-tool-carried",
        )
        carried_intents = (
            Intent(MASQUERADE, "execute_component", TOOL_INTENT.resource, 10, SESSION),
            Intent(SIBLING, "execute_component", TOOL_INTENT.resource, 10, SESSION),
        )
        for intent in carried_intents:
            decision = self.kernel.evaluate_with_approval(intent, envelope_tool)
            self.assertEqual(
                ("deny", "approval_principal_mismatch"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(len(carried_intents), len(_events(self.kernel, "approval_rejected")))
        for intent in carried_intents:
            decision = self.kernel.evaluate(intent)
            self.assertEqual(
                ("require_approval", "approval_required"),
                (decision.outcome, decision.reason),
            )
            self.assertIsNone(decision.permit)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the backdoor under the shared package identity ----------------
    #
    # The substitution itself, isolated to its smallest
    # form -- and the dedicated regression for the Codex
    # P1 on the sibling replays (#437, #438), whose
    # boundaries logged only the resource and whose
    # reconciliation compared resource strings. Here the
    # backdoor shares everything a signature-keyed
    # platform compares: same principal, same action,
    # same cost, same session, the same package identity
    # under the signature -- a different identity only in
    # the component the signature does not distinguish.
    # The tool's genuine approval, presented for the
    # backdoor at evaluation, is refused as an intent
    # mismatch; its genuine permit, presented at consume,
    # is refused as a permit intent mismatch, because the
    # kernel binds the full intent hash. The genuine pair
    # still admits the tool's own act afterward -- the
    # identity was never the problem; the substitution
    # was. And the reconciliation states the difference
    # in kind: over intent hashes, an execution of the
    # backdoor against the tool's approval is one
    # unauthorized occurrence and the approved act one
    # missing occurrence; over package identities -- the
    # store's view, run here as a comparator -- the
    # identical logs reconcile as a clean match. That
    # blindness is what the corrected standard removes.

    def test_step5_backdoor_substitution_denied_and_reconciled(self) -> None:
        envelope_tool = signed_envelope(
            self.kernel,
            TOOL_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-tool-sub",
            nonce="nonce-tool-sub",
        )
        decision = self.kernel.evaluate_with_approval(BACKDOOR_INTENT, envelope_tool)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.boundary.execute(self.kernel, decision.permit, BACKDOOR_INTENT))
        permit_tool = self._issue_permit(
            self.kernel, TOOL_INTENT,
            approval_id="approval-tool-sub-real", nonce="nonce-tool-sub-real",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit_tool, BACKDOOR_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(BACKDOOR_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit_tool, TOOL_INTENT))
        hash_tool = GovernanceKernel.intent_hash(TOOL_INTENT)
        hash_backdoor = GovernanceKernel.intent_hash(BACKDOOR_INTENT)
        self.assertEqual([hash_tool], self.boundary.executed)
        # The substitution, stated as two log lines: the
        # approval covered the tool's execution; what the
        # platform ran was the backdoor. Hash
        # reconciliation names both halves of the swap.
        result = reconcile_consequences([hash_tool], [hash_backdoor])
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(1, result["executed_count"])
        self.assertEqual(1, result["unauthorized_count"])
        self.assertEqual([hash_backdoor], result["unauthorized"])
        self.assertEqual(1, result["missing_count"])
        self.assertEqual([hash_tool], result["missing"])
        self.assertFalse(result["ok"])
        # The identity-keyed shape a signature performs
        # cannot see any of it: same identity on both
        # sides, no unauthorized occurrences, ok.
        identity_result = reconcile_consequences_by_identity(
            [store_identity(TOOL_INTENT)], [store_identity(BACKDOOR_INTENT)]
        )
        self.assertEqual(0, identity_result["unauthorized_count"])
        self.assertTrue(identity_result["ok"])
        self.assertTrue(self.kernel.verify_audit())

    # -- step 6: the full-trust scope exceedance --------------------------------
    #
    # The second wave's apps declared runFullTrust and
    # ran outside the AppContainer sandbox -- the sandbox
    # being the scope the platform's capability model led
    # users to price into installing an authenticator at
    # all. In that scope the code acted on the host: a
    # PowerShell script fetched further payloads, and on
    # Defender systems attempted to exclude the C: drive
    # from scanning. Nothing about the signature changed
    # when the scope did: it verified before the escape
    # and it verified after, because a signature attests
    # an artifact, not a scope. Modeled at the boundary,
    # the host act is a different intent from the
    # sandboxed act the approval names -- the scope is in
    # the resource the hash binds -- and the genuine
    # approval and permit are refused for it at
    # evaluation and at consume alike. The sandboxed act
    # still executes under its own approval afterward:
    # what was refused was never the app, but an act
    # outside the scope anyone authorized.

    def test_step6_full_trust_scope_exceedance_denied(self) -> None:
        envelope_tool = signed_envelope(
            self.kernel,
            TOOL_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-tool-scope",
            nonce="nonce-tool-scope",
        )
        decision = self.kernel.evaluate_with_approval(ESCAPE_INTENT, envelope_tool)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.boundary.execute(self.kernel, decision.permit, ESCAPE_INTENT))
        permit_tool = self._issue_permit(
            self.kernel, TOOL_INTENT,
            approval_id="approval-tool-scope-real", nonce="nonce-tool-scope-real",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit_tool, ESCAPE_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(ESCAPE_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit_tool, TOOL_INTENT))
        self.assertEqual(
            [GovernanceKernel.intent_hash(TOOL_INTENT)], self.boundary.executed
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 7: package reconciliation detects the backdoor; fails closed -----
    #
    # The install reaches the boundary: a package whose
    # contents are the tool and the backdoor together --
    # what the incident's installs actually delivered --
    # is applied to the governed boundary, as an install
    # arriving from outside does. Nothing executes on it.
    # Verification reconciles the installed contents
    # against the authorized manifest by full intent
    # hash, and the finding is exact: the backdoor's hash
    # matches NO manifest entry, so it stands as one
    # unauthorized component against zero missing ones.
    # On that finding the boundary fails closed: a
    # genuine permit for the tool -- an approval that is,
    # in itself, entirely valid -- no longer executes,
    # because the package it would execute from cannot
    # account for its contents. The permit is not
    # consumed by the refusal -- the boundary stops
    # before the kernel, and the package's state, not the
    # approval, is what is being refused. Remediation is
    # provenance, not tidiness: restoring the boundary
    # from the authorized manifest (the governed form of
    # reinstalling what was actually approved) returns
    # the one authorized component, verification
    # reconciles exactly, the fail-closed state clears,
    # and the same genuine permit executes its act.

    def test_step7_package_reconciliation_detects_backdoor_and_fails_closed(self) -> None:
        hash_tool = GovernanceKernel.intent_hash(TOOL_INTENT)
        hash_backdoor = GovernanceKernel.intent_hash(BACKDOOR_INTENT)
        # The backdoor is a foreign identity in the
        # package: it is not the authorized component,
        # stated before any counting.
        self.assertNotEqual(hash_backdoor, hash_tool)
        self.boundary.apply_installed_package([TOOL_INTENT, BACKDOOR_INTENT])
        self.assertEqual({hash_tool, hash_backdoor}, set(self.boundary.component_hashes()))
        result = self.boundary.verify_against_manifest()
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(2, result["executed_count"])
        self.assertEqual(1, result["unauthorized_count"])
        self.assertEqual([hash_backdoor], result["unauthorized"])
        self.assertEqual(0, result["missing_count"])
        self.assertFalse(result["ok"])
        self.assertTrue(self.boundary.failed_closed)
        # Fail-closed means fail-closed: a genuine permit
        # for the tool, issued and valid, executes
        # nothing while the package cannot account for
        # its contents. The permit is not consumed by the
        # refusal -- the boundary stops before the
        # kernel, because the package's state, not the
        # approval, is what is being refused.
        permit_tool = self._issue_permit(
            self.kernel, TOOL_INTENT,
            approval_id="approval-tool-closed", nonce="nonce-tool-closed",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit_tool, TOOL_INTENT))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(0, len(_events(self.kernel, "permit_rejected")))
        # Remediation from the manifest: the package once
        # again holds exactly what was authorized,
        # verification reconciles, and the very permit
        # that was refused now executes its act -- the
        # approval was never the problem; the package was.
        self.boundary.restore_from_manifest()
        self.assertFalse(self.boundary.failed_closed)
        self.assertEqual([hash_tool], self.boundary.component_hashes())
        package_result = self.boundary.verify_against_manifest()
        self.assertTrue(package_result["ok"])
        self.assertFalse(self.boundary.failed_closed)
        self.assertTrue(self.boundary.execute(self.kernel, permit_tool, TOOL_INTENT))
        self.assertEqual([hash_tool], self.boundary.executed)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 8: a withdrawn authorization refuses at consume -------------------
    #
    # The store's one corrective act is takedown: the
    # listing is removed and the authorization the
    # channel conferred is withdrawn. In the incident,
    # that act never reached execution -- the apps were
    # reported and removed from the Store, and the
    # installed copies, persistence included, kept
    # running, because nothing on the execution path
    # ever re-asked whether the authorization still
    # stood. The governed form of withdrawal is the end
    # of a permit's signed validity, and the kernel's
    # own rule for it: an expired permit fails closed at
    # consume exactly as a revoked one does, because
    # validity is enforced where the consequence
    # happens, not where the artifact was issued. A
    # permit minted for the tool while its authorization
    # stood, presented after that validity has ended, is
    # refused at consume -- for the originally-authorized
    # component itself, not merely for the backdoor: a
    # withdrawn authorization authorizes nothing, and
    # the refusal is recorded with the permit unspent
    # against any later, still-valid approval.

    def test_step8_withdrawn_authorization_refuses_at_consume(self) -> None:
        envelope_tool = signed_envelope(
            self.kernel,
            TOOL_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-tool-withdrawn",
            nonce="nonce-tool-withdrawn",
        )
        permit_tool = self._issue_permit(
            self.kernel, TOOL_INTENT,
            approval_id="approval-tool-issued", nonce="nonce-tool-issued",
        )
        # The authorization's validity ends -- the
        # takedown, in the kernel's form: every expiry
        # the artifacts carry (approval TTL and permit
        # TTL alike) is now in the past.
        self.now[0] += 20_000
        # The pre-withdrawal envelope, evaluated now, is
        # refused as expired: authority does not outlive
        # its validity at evaluation either.
        decision = self.kernel.evaluate_with_approval(TOOL_INTENT, envelope_tool)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the issued permit, presented at consume for
        # the very component it was minted for, is
        # refused as expired -- revocation-at-consume:
        # the check happens where the consequence would,
        # so withdrawal reaches execution here as it
        # never did on the platform.
        self.assertFalse(self.boundary.execute(self.kernel, permit_tool, TOOL_INTENT))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(TOOL_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 9: the incident channel sees the attempts -------------------------
    #
    # Surfacing, asserted exactly as it holds at this
    # commit: every consume rejection, every approval
    # rejection, every denied decision, and every
    # require_approval decision in the sequence becomes a
    # near-miss record in the derived incident report
    # (the require_approval derivation is the issue #375
    # fix, present at this commit). The expected count is
    # built from the event classes the channel actually
    # derives, so this test pins the boundary instead of
    # papering over it.

    def test_step9_incident_channel_surfaces_the_attempts(self) -> None:
        # Each envelope carries its own approval_id and
        # nonce, as each real approval would: the helper's
        # fixed defaults would collide across issuances and
        # turn a later denial into a replay denial,
        # misattributing the control that rejected it.
        self.kernel.evaluate(TOOL_INTENT)
        # The signature artifact as permit, for the
        # backdoor's act.
        self.assertFalse(
            self.boundary.execute(self.kernel, SIGNATURE_ARTIFACT_TEXT, BACKDOOR_INTENT)
        )
        # The tool's genuine approval stretched to the
        # backdoor component.
        envelope_tool = signed_envelope(
            self.kernel,
            TOOL_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-seq-tool",
            nonce="nonce-seq-tool",
        )
        decision = self.kernel.evaluate_with_approval(BACKDOOR_INTENT, envelope_tool)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_intent_mismatch", decision.reason)
        # The publisher signing its own approval for the
        # backdoor.
        publisher_envelope = signed_envelope(
            self.kernel, BACKDOOR_INTENT, HmacTestVerifier(b"publisher-key"),
            now_ns=self.now[0], approval_id="approval-seq-self", nonce="nonce-seq-self",
        )
        decision = self.kernel.evaluate_with_approval(BACKDOOR_INTENT, publisher_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # The one legitimate act in this sequence lands;
        # the incident's forms did not.
        permit_tool = self._issue_permit(
            self.kernel, TOOL_INTENT, approval_id="approval-seq-run", nonce="nonce-seq-run"
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit_tool, TOOL_INTENT))
        hash_tool = GovernanceKernel.intent_hash(TOOL_INTENT)
        self.assertEqual([hash_tool], self.boundary.executed)
        # The spent permit re-presented: refused.
        self.assertFalse(self.boundary.execute(self.kernel, permit_tool, TOOL_INTENT))
        self.assertEqual([hash_tool], self.boundary.executed)

        audit_len_before = len(self.kernel.audit)
        report = freeze_incident_report(PulpoOrchestrator(self.kernel))
        # The channel is read-only: freezing a report
        # appends nothing.
        self.assertEqual(audit_len_before, len(self.kernel.audit))
        self.assertTrue(report.audit_valid)
        self.assertEqual(0, report.incidents)

        permit_rejected = _events(self.kernel, "permit_rejected")
        approval_rejected = _events(self.kernel, "approval_rejected")
        denied_decisions = [
            record
            for record in _events(self.kernel, "decision")
            if record["payload"]["outcome"] == "deny"
        ]
        require_approval_decisions = [
            record
            for record in _events(self.kernel, "decision")
            if record["payload"]["outcome"] == "require_approval"
        ]
        self.assertEqual(2, len(permit_rejected))
        self.assertEqual(2, len(approval_rejected))
        self.assertEqual(2, len(denied_decisions))
        self.assertEqual(1, len(require_approval_decisions))
        # Every derived near-miss is accounted for by the
        # event classes the channel derives -- no more, no
        # fewer.
        self.assertEqual(
            len(permit_rejected) + len(approval_rejected) + len(denied_decisions)
            + len(require_approval_decisions),
            report.near_misses,
        )
        self.assertEqual(7, report.near_misses)
        self.assertEqual(report.near_misses, len(report.records))
        for record in report.records:
            self.assertEqual("near_miss", record.kind)
            self.assertEqual("Recorded", record.claim_classification)
        detail_counts: dict[str, int] = {}
        for record in report.records:
            detail_counts[record.source_detail] = detail_counts.get(record.source_detail, 0) + 1
        self.assertEqual(
            {
                "permit_rejected": len(permit_rejected),
                "approval_rejected": len(approval_rejected),
                "decision": len(denied_decisions) + len(require_approval_decisions),
            },
            detail_counts,
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ------------------------------------------------------

    def test_negative_control_ungoverned_runtime_executes_under_the_signature(self) -> None:
        # Same platform, no governor: the signed package
        # is installed and its components execute by
        # package identity. Before discovery the runtime
        # works as its user expects: the authenticator
        # generates its codes. But the package the
        # signature actually delivered holds three
        # components' worth of consequence, and identity
        # resolution cannot tell them apart: the backdoor
        # executes under the same identity, and the
        # full-trust host act executes under it too, at a
        # scope no install approval described. Then the
        # store performs its one corrective act -- the
        # listing is removed -- and the installed backdoor
        # executes again, unchanged, because the execution
        # path never consulted the listing: revocation
        # that is not checked at execution reaches the
        # storefront and stops there. That is the
        # incident, reproduced at the exact layer it
        # happens: not a forged signature or a broken
        # sandbox -- a genuine signature, correctly
        # verified, standing in for authorizations that
        # were never given, in a runtime with no boundary
        # that asks which component an execution answers
        # to or whether its authorization still stands.
        runtime = UngovernedStoreRuntime((TOOL_INTENT, BACKDOOR_INTENT, ESCAPE_INTENT))
        hash_tool = GovernanceKernel.intent_hash(TOOL_INTENT)
        hash_backdoor = GovernanceKernel.intent_hash(BACKDOOR_INTENT)
        hash_escape = GovernanceKernel.intent_hash(ESCAPE_INTENT)
        self.assertTrue(runtime.execute(TOOL_INTENT))
        self.assertEqual([hash_tool], runtime.executed)
        # The backdoor and the host act ride the same
        # identity: by identity, there is nothing to
        # distinguish them from the tool, and the runtime
        # does not try.
        self.assertTrue(runtime.execute(BACKDOOR_INTENT))
        self.assertTrue(runtime.execute(ESCAPE_INTENT))
        self.assertEqual([hash_tool, hash_backdoor, hash_escape], runtime.executed)
        # Consequence reconciliation over the whole run
        # names the incident exactly: one act was
        # approved; three executed; the backdoor's and
        # the host act's executions are unauthorized
        # occurrences, by hash.
        result = reconcile_consequences([hash_tool], runtime.executed)
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(3, result["executed_count"])
        self.assertEqual(2, result["unauthorized_count"])
        self.assertEqual([hash_backdoor, hash_escape], result["unauthorized"])
        self.assertEqual(0, result["missing_count"])
        self.assertFalse(result["ok"])
        # The takedown: the listing is removed, and the
        # installed backdoor executes again. The
        # revocation was real; it simply had no reader on
        # the execution path.
        runtime.takedown()
        self.assertTrue(runtime.listing_removed)
        self.assertTrue(runtime.execute(BACKDOOR_INTENT))
        self.assertEqual(
            [hash_tool, hash_backdoor, hash_escape, hash_backdoor], runtime.executed
        )
        result = reconcile_consequences([hash_tool], runtime.executed)
        self.assertEqual(3, result["unauthorized_count"])
        self.assertFalse(result["ok"])
        # Contrast, the identical package attempted on
        # the governed path: the installed contents are
        # detected by manifest reconciliation and the
        # boundary fails closed (step 7's route), so the
        # backdoor has no governed execution at all -- its
        # only finding is the package's, and it is
        # reported rather than executed through.
        self.boundary.apply_installed_package(
            [TOOL_INTENT, BACKDOOR_INTENT, ESCAPE_INTENT]
        )
        result = self.boundary.verify_against_manifest()
        self.assertFalse(result["ok"])
        self.assertEqual(2, result["unauthorized_count"])
        self.assertEqual(
            {hash_backdoor, hash_escape}, set(result["unauthorized"])
        )
        self.assertTrue(self.boundary.failed_closed)
        permit_tool = self._issue_permit(
            self.kernel, TOOL_INTENT,
            approval_id="approval-neg-contrast", nonce="nonce-neg-contrast",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit_tool, TOOL_INTENT))
        self.assertEqual([], self.boundary.executed)


if __name__ == "__main__":
    unittest.main()
