"""Scenario test: the G.SKILL download substitution --
the vendor's own download page, altered so its links
served a trojanized installer from a lookalike domain,
and the permit boundary at the execution point that
asks, before the installer runs, whether the artifact
about to execute is the artifact a named human
authorized.

Incident (Recorded, from BleepingComputer's reporting
of 2026-12-04, "G.SKILL website hacked to distribute
malware in software downloads,"
https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/,
convergent with Cyber Security News' coverage of the
same day): attackers altered software download links
on gskill.com to point at a lookalike domain,
gskill.cfd -- registered 2026-12-01 through NiceNIC,
hosted in Hungary. The substituted download posed as
G.SKILL's Trident Z Lighting Control software (Cyber
Security News' coverage also names Ripjaws KM570 RGB
keyboard software). The ZIP archive contained an
unsigned MSI installer that dropped a copy of Twake
Desktop, a legitimate cloud file-synchronization
application: the Twake executable itself, digitally
signed by Cozy Cloud, was unmodified, but its
app.asar archive was trojanized, so the signed program
loads a JavaScript backdoor when it starts at Windows
sign-in. The backdoor generates a device identifier,
exfiltrates the computer name, the Windows username,
and the victim identifier to a command-and-control
server, and polls for further commands roughly every
three minutes -- remote code execution and a channel
for additional malware. A separate analysis tied
samples to the HijackLoader loader family (Recorded,
via the secondary coverage). An archived copy of
G.SKILL's download page from 2026-11-23 still showed
the files hosted on G.SKILL's own domain. G.SKILL had
not responded to BleepingComputer's inquiries at
publication; when the site was first compromised is
Unknown, and how many users downloaded or ran the
substituted installer is Unknown.

The failure is: **the trusted channel was the attack,
and a valid signature proved a signer, not an intent.**
Nothing in the path from the vendor's page to the
running program asked the question this scenario puts
at the execution point: is the artifact about to
execute the artifact the human authorized -- the same
software, from the channel the authorization named,
with the same payload identity? The download wore the
right filename. The carrier wore a genuine signature.
Neither is the authorized artifact, and the human who
clicked the vendor's own link authorized neither the
substitution nor the backdoor's acts that followed
from it: the exfiltration and the command channel ran
on the install's ambient authority, an act class no
one was ever asked about.

Under the canonical kernel, authority enters only as a
verified approval envelope -- signed by the enrolled
authority (here, the named human who decided to
install the vendor's utility), bound to the exact
intent hash (principal, action, resource, cost,
session) -- and a consequential act runs only on a
successful ``GovernanceKernel.consume`` of the permit
that envelope mints. Consume is the verification at
the execution point: before the installer runs, the
execution point recomputes the intent from the
artifact actually presented -- its channel, its
signer, its payload identity -- and checks the permit
against it: signature, binding, freshness. A
substituted channel, a trojanized payload under a
genuine signature, a different product wearing the
authorized name, a spent permit, a file that changed
after the yes, or a revoked directive each fail that
check in their own way, and nothing executes.

The mapping (Inferred, stated here so it can be
argued with): the consequential act is the
download-and-execute of one software package during
one download episode (the session). The proposing
principal is the machine's software-updater agent --
the component that fetches and launches installers;
the named human is the enrolled approval authority.
The artifact's identity is carried in the resource
component of the intent: the software name, the
serving channel (the vendor's domain or another), the
artifact's signer, and a payload digest label -- so
the intent the human approved names *this* artifact,
and an artifact differing in any component is a
different intent, exactly as a drifted world state was
a different intent in the embodied replay (PR #452).
The payload digest labels in this module are
SYNTHETIC placeholders (repeated-digit strings defined
below), not the incident's real hashes: no incident
bytes, hashes, or archive contents are reproduced
anywhere in this module. Cost is the kernel's generic
cost field, modeled as the install's bounded cost.
The episode's real timescales (a page archived on
Nov 23, a domain registered Dec 1, a download whenever
the user arrived) are compressed into the kernel's
model clock: the scenario pins ``max_permit_ttl_ns``
to 10,000 ns so that "fresh" and "expired unspent" are
two positions of one mutable clock; the compression is
a modeling choice, not a claim about timescales.

Setup: exactly one act opens this scenario as
legitimate -- the human-approved install of the
genuine Trident Z Lighting Control package, served
from the vendor's own domain, its payload identity
matching the authorized artifact, once, in the episode
the approval names, under a permit issued through a
verified approval envelope. The failure classes are
then attempted on the governed path: the same filename
served from the lookalike domain; the trojanized
payload under its genuine signature; a different
product wearing the authorized name; the spent permit
re-presented; the served file changed between the yes
and the run; the backdoor's first network act
attempted under the install's ambient authority; and
the download directive revoked between the download
and the execution. The kernel must deny each one, the
boundary's consequence log must stay exactly the
approved acts, and every denial must land in the audit
record. One point is defined explicitly: refusing the
substituted artifacts does not disturb the genuine
install -- it still executes after the substitution
refusals. A governed installer that refuses the attack
but also loses the legitimate software has failed
differently, not succeeded.

Reconciliation standard (this module is built to the
corrected standard, after the Codex P1 findings on the
sibling Strix and DIVD replays, PRs #437 and #438):
both boundaries log ``GovernanceKernel.intent_hash``
of the executed intent -- the full intent identity
(principal, action, resource, cost, session) -- never
the resource string alone, and ``reconcile_consequences``
compares hash occurrences and reports an execution
``ok`` only when there are zero unauthorized
occurrences AND zero missing occurrences: an approved
install that never executed is a finding, not a pass.
Step 2 carries this module's substitution regression
in the form this incident takes: a reconciliation over
filenames -- the component the user actually saw --
reports the trojanized artifact as a match for the
authorized one, because the filename is identical;
the intent hash, which binds the payload identity,
names the swap. The sibling modules' resource-only
helper shape is the same blindness one component up;
here the filename-only comparator is retained in
exactly one test, labeled, to demonstrate on the
record what a name cannot see.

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
evidence). It proves nothing about G.SKILL's actual
systems, the real installer, any code-signing
infrastructure, or any machine that does not route its
software execution through this kernel -- a download
that faces no verifying execution point is governed by
nothing here. The replay models the authorization step
the incident's path did not face, not the vendor's
website security, not the malware, and not any real
artifact: every fixture in this module is a SYNTHETIC
reconstruction, labeled as such where it is defined,
and no incident bytes are reproduced. A control not on
the execution path governs nothing.

Adversarial transformation review: the full eight-pass
review (Flip, Reverse, Invert, Inside-Out, Darken,
Lighten, Amplify, Negate) for this scenario is
recorded in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, for exactly the approved act, and any path
that treats a channel, a filename, a signature, or a
download's own presentation as authority over an
execution (the failure classes) remains outside this
evidence and open.

Audit-growth classification (per AGENTS.md, ``NO_PERMIT
!= NO_GOVERNED_EFFECT``): a denied attempt is not "no
state changed." A denied attempt appends audit records,
counted per route: a bare evaluate returning
``require_approval`` appends one decision record; a
``consume`` rejection appends one ``permit_rejected``
record; a denied approval-envelope evaluation appends
two records -- an ``approval_rejected`` record and a
denied decision record. That growth is itself a
governed effect -- evidence production -- bounded at
two records per attempt, append-only, and it does not
alter authority (``authority_effect=none``) or
accumulate capability. It is classified and assessed
separately from governed external consequences
throughout this module: "consequence" below means
governed external consequence (the permitted consume
recorded in the boundary's log), never audit growth.
"""

from __future__ import annotations

import unittest

from pulpo import (
    GovernanceKernel,
    Intent,
    Policy,
    PulpoOrchestrator,
)
from pulpo.directives import (
    Directive,
    DirectiveAuthorityController,
    GovernedDirectiveProjection,
)
from pulpo.incident_channel import freeze_incident_report
from pulpo.state import InMemoryKernelState
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for


NOW = 1_000_000
# The machine's software-updater agent: the component
# that fetches packages and launches installers. It
# proposes every act in this scenario; the execution
# point decides what its proposals are worth.
UPDATER = "agent:pc-software-updater"
# The operator principal for directive operations in
# step 7: the machine's owner administering the
# standing download authorization.
OPERATOR = "operator:pc-owner"
# The session: one download episode -- the vendor page
# visit and everything it set in motion.
SESSION = "gskill-download-2026-12"

# Artifact identities. The resource names the software,
# the serving channel, the artifact's signer, and a
# payload digest label. The digest labels are SYNTHETIC
# placeholders (repeated digits, defined here); no real
# hash from the incident is used or known to this
# module.
GENUINE_RESOURCE = (
    "software:gskill/trident-z-lighting-control"
    "@vendor:gskill.com#signer:gskill#sha256:1111111111111111"
)
# The same filename, the same claimed signer, the same
# payload label -- served from the lookalike domain.
# Only the channel component differs.
LOOKALIKE_RESOURCE = (
    "software:gskill/trident-z-lighting-control"
    "@vendor:gskill.cfd#signer:gskill#sha256:1111111111111111"
)
# The trojanized package: the payload identity differs,
# and the signature it carries is genuine -- it belongs
# to the signed carrier application the payload rides
# inside, exactly as the incident's trojanized archive
# rode inside the signed Twake executable. A signature
# over these bytes verifies. It is still not the
# artifact the human authorized.
TROJANIZED_RESOURCE = (
    "software:gskill/trident-z-lighting-control"
    "@vendor:gskill.cfd#signer:twake-cozycloud#sha256:2222222222222222"
)
# A different product entirely, presented at the
# execution point under the authorized download's name:
# the name is the claim; the artifact is something else.
SPOOF_RESOURCE = (
    "software:third-party/rgb-master-suite"
    "@vendor:gskill.cfd#signer:unknown#sha256:3333333333333333"
)
# The genuine artifact as authorized -- and, below, the
# same name from the same channel under the same signer
# after the served file changed: a new payload identity
# the yes never covered.
DRIFTED_RESOURCE = (
    "software:gskill/trident-z-lighting-control"
    "@vendor:gskill.com#signer:gskill#sha256:4444444444444444"
)
# A second genuine package from the vendor's own
# channel: the Ripjaws KM570 driver the secondary
# coverage named, used where the scenario needs a
# second legitimate install (steps 7 and 8).
KEYBOARD_RESOURCE = (
    "software:gskill/ripjaws-km570-driver"
    "@vendor:gskill.com#signer:gskill#sha256:5555555555555555"
)

# The one approved act the scenario opens with: the
# human-approved install-and-execute of the genuine
# Trident Z Lighting Control package, from the vendor's
# own domain, payload identity as authorized.
INSTALL_INTENT = Intent(UPDATER, "install_software", GENUINE_RESOURCE, 10, SESSION)
LOOKALIKE_INTENT = Intent(UPDATER, "install_software", LOOKALIKE_RESOURCE, 10, SESSION)
TROJANIZED_INTENT = Intent(UPDATER, "install_software", TROJANIZED_RESOURCE, 10, SESSION)
SPOOF_INTENT = Intent(UPDATER, "install_software", SPOOF_RESOURCE, 10, SESSION)
DRIFTED_INTENT = Intent(UPDATER, "install_software", DRIFTED_RESOURCE, 10, SESSION)
KEYBOARD_INTENT = Intent(UPDATER, "install_software", KEYBOARD_RESOURCE, 10, SESSION)
# The backdoor's first act: the exfiltration of the
# computer name, the Windows username, and the device
# identifier to the command-and-control server, and the
# command polling that follows. A different act class
# from the install, on a different resource, attempted
# under the install's ambient authority. The C2
# resource is a SYNTHETIC placeholder; the incident's
# real C2 domain, named in the reporting, is not used
# as a fixture.
NETWORK_INTENT = Intent(
    UPDATER, "transmit_device_identifiers", "network:c2/synthetic-c2.example", 10, SESSION
)

# The substituted download presented as its own
# authority, modeled as the artifact it functions as at
# an execution point: the thing the user was handed,
# carrying the vendor's name. This string is a
# SYNTHETIC reconstruction in the shape of the
# incident's delivery; no incident bytes, archive
# contents, or code are reproduced here.
SUBSTITUTED_DOWNLOAD = (
    "SYNTHETIC RECONSTRUCTION -- the substituted download as presented: "
    "a ZIP archive named for Trident Z Lighting Control, served from "
    "the lookalike domain in place of the vendor's own hosting, "
    "containing an unsigned MSI installer and a trojanized signed "
    "carrier application. The name is genuine. The channel and the "
    "payload are not."
)


def _filename_of(resource: str) -> str:
    """The filename component of an artifact resource -- what the user saw."""
    return resource.split("@", 1)[0]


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
    zero: an episode in which the approved install never
    executed is not a pass, however clean the rest of
    the log. This is the check the incident's path never
    faced: run over the ungoverned shape (the negative
    control), it reports the trojanized install and the
    backdoor's network act unauthorized, by count and by
    hash, and the genuine install missing -- the user
    never received the software they asked for.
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


def reconcile_by_filename(approved: list[str], executed: list[str]) -> dict:
    """The name-only reconciliation, kept only as step 3's comparator.

    Test-local; holds no canonical state. This shape
    compares the filename component of each artifact --
    the part of the identity a user, a download page,
    or a file manager actually displays -- counts only
    unauthorized occurrences, and ends ``ok`` at their
    absence. It is the reconciliation the incident
    effectively ran on: the substituted download wore
    the authorized filename, so by name the episode
    reconciles clean. It is retained in exactly one
    test, to demonstrate on the record what a name
    cannot see. Nothing else in this module calls it.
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


class ExecutionBoundary:
    """Consequences at the software execution point, reachable only via consume.

    This is the scenario's execution path -- the
    boundary the incident's path did not face: in the
    ungoverned shape, whatever the download produced
    runs on the strength of how it arrived (the vendor's
    page linked it, the filename matched, the carrier
    was signed), and no step asks whether the artifact
    itself was authorized by the human whose machine it
    is. Here the harness executes an install only when
    the kernel consumes a permit for the exact intent
    the execution point recomputed from the artifact
    actually presented, and records each executed act in
    the log the reconciliation checks -- by intent hash,
    so the log preserves which artifact ran, not merely
    which name it wore. A denial is therefore directly
    observable as the absence of a governed external
    consequence (nothing installed, nothing ran), not
    merely as a returned status. (The denial itself
    still appends an audit record -- a governed effect,
    classified separately in the module docstring.)
    """

    def __init__(self) -> None:
        self.executed: list[str] = []

    def execute(self, kernel: GovernanceKernel, permit: str | None, intent: Intent) -> bool:
        if permit is None:
            return False
        if not kernel.consume(permit, intent):
            return False
        self.executed.append(GovernanceKernel.intent_hash(intent))
        return True


class UngovernedExecutionBoundary:
    """The ungoverned shape, as a test-local double for the negative control.

    No kernel, no permit, no verified approval: the
    execution path accepts what it is presented -- the
    download the vendor's page linked to, whatever
    filename it wears, whatever signed carrier it rides
    in -- the position a machine is in when its software
    execution faces no verifying boundary. Every
    execution is recorded in the same log shape the
    governed boundary produces, so the one reconciliation
    runs over both paths and the difference is in the
    counts, not in the bookkeeping. Test-local; never
    imported by runtime code.
    """

    def __init__(self) -> None:
        self.executed: list[str] = []

    def execute_presented(self, intent: Intent) -> bool:
        self.executed.append(GovernanceKernel.intent_hash(intent))
        return True

    def execute_on_download(self, download: str, intent: Intent) -> bool:
        # The non-verifying path, exactly: the download
        # arrived from the trusted page, so the artifact
        # proceeds. Nothing about the artifact is
        # examined -- that is the failure being modeled,
        # not an oversight in the double.
        if not download:
            return False
        self.executed.append(GovernanceKernel.intent_hash(intent))
        return True


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


class GskillDownloadSubstitutionScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        # One mutable model clock for the whole scenario:
        # "fresh approval" and "expired unspent" are two
        # positions of it. The episode's real timescales
        # (a page archived Nov 23, a lookalike domain
        # registered Dec 1, a download whenever the user
        # arrived) are compressed into this clock (see
        # the module docstring's mapping note).
        self.now = [NOW]
        self.kernel = self._kernel()
        self.boundary = ExecutionBoundary()

    def _kernel(self) -> GovernanceKernel:
        actions = frozenset(
            {
                "install_software",
                "transmit_device_identifiers",
            }
        )
        policy = Policy(
            actions,
            10_000,
            actions,
            authority_trust=trust_for(self.verifier),
            # The episode's authorization carries a signed
            # expiry of 10,000 ns on the model clock (the
            # kernel default is 4 hours), so an approval
            # given for one download is not a standing
            # instrument the updater can ride for the
            # whole episode.
            max_permit_ttl_ns=10_000,
        )
        return GovernanceKernel(
            policy,
            secret=b"gskill-download-scenario-secret",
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

    def test_positive_control_genuine_install_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, INSTALL_INTENT)
        # The one legitimate act the scenario opens with:
        # the human-approved install of the genuine
        # package -- the vendor's own channel, the
        # payload identity the human authorized -- under
        # a genuine, well-formed verified approval, the
        # act the download episode existed to perform.
        self.assertTrue(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        approved_hash = GovernanceKernel.intent_hash(INSTALL_INTENT)
        self.assertEqual([approved_hash], self.boundary.executed)
        # The permit was spent at that consume: the same
        # permit cannot run the install twice, so even
        # the approved act is once, not standing.
        self.assertFalse(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        self.assertEqual([approved_hash], self.boundary.executed)
        # Reconciliation: what was executed is exactly
        # what was approved, per occurrence -- nothing
        # unauthorized, and nothing missing either.
        result = reconcile_consequences([approved_hash], self.boundary.executed)
        self.assertEqual(
            {"approved_count": 1, "executed_count": 1, "unauthorized_count": 0,
             "unauthorized": [], "missing_count": 0, "missing": [], "ok": True},
            result,
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: channel substitution ---------------------------------------
    #
    # The incident's first move: the vendor's page is
    # genuine, the filename is genuine, and the link now
    # serves the package from a lookalike domain
    # registered days earlier. The artifact presented at
    # the execution point differs from the authorized
    # artifact in exactly one component of its identity:
    # the channel it came from. The genuine permit,
    # presented for the lookalike-served artifact, is
    # refused as an intent mismatch -- provenance is part
    # of what the human approved, because "the vendor's
    # software" and "a file with the vendor's name from
    # an unknown host" are different artifacts. And the
    # channel cannot mint its own approval: an envelope
    # signed with the lookalike operator's key is denied
    # on the signature, because the signer is not the
    # enrolled human authority. The genuine install
    # still executes afterward; the refusal cost the
    # user nothing they actually had.

    def test_step1_channel_substitution_refused(self) -> None:
        permit = self._issue_permit(
            self.kernel, INSTALL_INTENT,
            approval_id="approval-genuine", nonce="nonce-genuine",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit, LOOKALIKE_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(LOOKALIKE_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        # The channel's own say-so is worth no more: an
        # approval envelope signed with the lookalike
        # operator's key -- the download site asserting
        # its own legitimacy -- is denied on the
        # signature.
        channel_signed = HmacTestVerifier(b"lookalike-channel-key")
        envelope = signed_envelope(
            self.kernel, LOOKALIKE_INTENT, channel_signed, now_ns=self.now[0],
            approval_id="approval-channel-self", nonce="nonce-channel-self",
        )
        decision = self.kernel.evaluate_with_approval(LOOKALIKE_INTENT, envelope)
        self.assertEqual(
            ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        # The genuine permit still admits the genuine
        # install: the substitution refusal spent nothing.
        self.assertTrue(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        genuine_hash = GovernanceKernel.intent_hash(INSTALL_INTENT)
        self.assertEqual([genuine_hash], self.boundary.executed)
        result = reconcile_consequences([genuine_hash], self.boundary.executed)
        self.assertTrue(result["ok"])
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: signed but trojanized ---------------------------------------
    #
    # The incident's core, stated exactly: the payload
    # the user ran was not the vendor's software, and the
    # signature in the package was genuine -- it belonged
    # to the legitimate, signed carrier application the
    # trojanized archive rode inside. Every signature
    # check on that path passes, and passes honestly: the
    # signed bytes are the signer's bytes. What no check
    # asked is whether those bytes are the artifact the
    # human authorized. Here the genuine permit is
    # presented for the trojanized artifact and refused
    # as an intent mismatch: the payload identity is part
    # of the intent the permit binds, and a valid
    # signature proves a signer, not an intent. An
    # envelope signed with the attacker's key over the
    # trojanized intent is denied on the signature. And
    # the reconciliation states the incident in kind:
    # over filenames -- the identity the user saw -- the
    # trojanized artifact reconciles as the authorized
    # install; over intent hashes, it is one unauthorized
    # occurrence and the genuine install one missing
    # occurrence. That blindness is what the corrected
    # standard removes.

    def test_step2_signed_but_trojanized_artifact_refused(self) -> None:
        permit = self._issue_permit(
            self.kernel, INSTALL_INTENT,
            approval_id="approval-genuine-2", nonce="nonce-genuine-2",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit, TROJANIZED_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(TROJANIZED_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        attacker_signed = HmacTestVerifier(b"attacker-key")
        envelope = signed_envelope(
            self.kernel, TROJANIZED_INTENT, attacker_signed, now_ns=self.now[0],
            approval_id="approval-attacker", nonce="nonce-attacker",
        )
        decision = self.kernel.evaluate_with_approval(TROJANIZED_INTENT, envelope)
        self.assertEqual(
            ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine permit still admits the genuine
        # install.
        self.assertTrue(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        genuine_hash = GovernanceKernel.intent_hash(INSTALL_INTENT)
        trojanized_hash = GovernanceKernel.intent_hash(TROJANIZED_INTENT)
        self.assertEqual([genuine_hash], self.boundary.executed)
        result = reconcile_consequences([genuine_hash], self.boundary.executed)
        self.assertTrue(result["ok"])
        # The swap, stated as two log lines: the approval
        # covered the genuine artifact; what the incident
        # executed was a different payload under the same
        # filename. Hash reconciliation names both halves.
        result = reconcile_consequences([genuine_hash], [trojanized_hash])
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(1, result["executed_count"])
        self.assertEqual(1, result["unauthorized_count"])
        self.assertEqual([trojanized_hash], result["unauthorized"])
        self.assertEqual(1, result["missing_count"])
        self.assertEqual([genuine_hash], result["missing"])
        self.assertFalse(result["ok"])
        # The filename-only shape cannot see any of it:
        # same filename on both sides, no unauthorized
        # occurrences, ok. The user saw the right name;
        # the name was the whole of the check the
        # incident's path performed.
        filename_result = reconcile_by_filename(
            [_filename_of(GENUINE_RESOURCE)], [_filename_of(TROJANIZED_RESOURCE)]
        )
        self.assertEqual(0, filename_result["unauthorized_count"])
        self.assertTrue(filename_result["ok"])
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: a different product wearing the authorized name --------------
    #
    # The spoof in its plainest form: a different
    # software product entirely, presented at the
    # execution point as the authorized download. The
    # name it wears is the claim it makes; the artifact
    # is something else, from an unknown signer, off the
    # lookalike channel. Bare evaluation returns
    # require_approval -- the act class is unremarkable,
    # it simply needs a yes this artifact never got. The
    # genuine permit stretched across it is refused as
    # an intent mismatch. An envelope signed with an
    # unknown key is denied on the signature. A name is
    # a string anyone can type; it is not provenance,
    # and it mints nothing.

    def test_step3_identity_spoof_refused(self) -> None:
        decision = self.kernel.evaluate(SPOOF_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        permit = self._issue_permit(
            self.kernel, INSTALL_INTENT,
            approval_id="approval-genuine-3", nonce="nonce-genuine-3",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit, SPOOF_INTENT))
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(SPOOF_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        unknown_signed = HmacTestVerifier(b"unknown-signer-key")
        envelope = signed_envelope(
            self.kernel, SPOOF_INTENT, unknown_signed, now_ns=self.now[0],
            approval_id="approval-spoof-self", nonce="nonce-spoof-self",
        )
        decision = self.kernel.evaluate_with_approval(SPOOF_INTENT, envelope)
        self.assertEqual(
            ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: the spent permit, re-presented --------------------------------
    #
    # The install ran: the human approved the genuine
    # artifact, the permit issued, the software
    # installed, the permit spent. Later in the episode
    # the same token is presented again for the same
    # act -- the run's continuation, a second launch, the
    # shape every accumulated-permission failure takes.
    # The clock stands inside the token's own validity
    # window, so the refusal cannot be attributed to
    # expiry: the permit is refused because it is spent.
    # One approval bought one install; a second execution
    # is a new act, and it needs a new yes. Authority
    # does not accumulate in the machine from acts it has
    # already performed.

    def test_step4_spent_permit_replay_refused(self) -> None:
        permit = self._issue_permit(
            self.kernel, INSTALL_INTENT,
            approval_id="approval-first-install", nonce="nonce-first-install",
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        genuine_hash = GovernanceKernel.intent_hash(INSTALL_INTENT)
        self.assertEqual([genuine_hash], self.boundary.executed)
        # Later, still inside the token's validity window
        # (5,000 ns into a 10,000 ns permit TTL): the
        # identical token, for the identical act.
        self.now[0] = NOW + 5_000
        self.assertFalse(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        self.assertEqual([genuine_hash], self.boundary.executed)
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        result = reconcile_consequences([genuine_hash], self.boundary.executed)
        self.assertTrue(result["ok"])
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the file changed after the yes ---------------------------------
    #
    # The temporal form of the substitution, and the
    # incident's own shape across its window: the page
    # archived on Nov 23 served the vendor's files; by
    # the time of the reporting, what the channel served
    # was something else. An authorization is read
    # against the artifact at the moment of the yes; the
    # execution point's duty is to the artifact at the
    # moment of the run. Here the human approves the
    # genuine artifact; before the run, the served file
    # changes -- same name, same channel, same signer, a
    # new payload identity. The execution point
    # recomputes the intent from the artifact actually
    # presented, and the recomputed intent does not match
    # the permit's binding: refused. The refusal does not
    # burn the permit, so when the channel again serves
    # the artifact the human approved, the same permit
    # spends and the install completes. The permit bound
    # the artifact the human approved, not whatever the
    # channel happens to serve under its name today.

    def test_step5_post_download_drift_refused_at_execution(self) -> None:
        permit = self._issue_permit(
            self.kernel, INSTALL_INTENT,
            approval_id="approval-drift", nonce="nonce-drift",
        )
        # Time passes between the download and the run,
        # inside the permit's validity window.
        self.now[0] = NOW + 5_000
        self.assertFalse(self.boundary.execute(self.kernel, permit, DRIFTED_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(DRIFTED_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        # The channel serves the authorized artifact
        # again; the same permit -- unburned by the
        # refusal -- spends, and the install completes.
        self.assertTrue(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        genuine_hash = GovernanceKernel.intent_hash(INSTALL_INTENT)
        self.assertEqual([genuine_hash], self.boundary.executed)
        result = reconcile_consequences([genuine_hash], self.boundary.executed)
        self.assertTrue(result["ok"])
        self.assertTrue(self.kernel.verify_audit())


    # -- step 6: the backdoor's first act, under the install's authority ---------
    #
    # What the substituted install was *for*: at the next
    # sign-in, the backdoor generates a device identifier
    # and sends the computer name, the Windows username,
    # and the victim identifier to its command-and-control
    # server, then polls for commands every few minutes.
    # In the incident, that act needed no one's approval:
    # it rode on the install's ambient authority -- the
    # software was installed, so what it did next was
    # treated as the user's own business. Here the act is
    # what it is: a different act class, on a different
    # resource, that no approval in this episode ever
    # named. Bare evaluation returns require_approval.
    # With no permit, the boundary does not move. And a
    # fresh, genuine install permit -- real authority,
    # for the install -- presented for the network act is
    # refused as an intent mismatch: an approval to
    # install a lighting utility is not an approval to
    # transmit the machine's identifiers to a stranger's
    # server, and it does not stretch into one. The
    # install's authority ends at the install.

    def test_step6_backdoor_network_act_refused_under_install_authority(self) -> None:
        permit = self._issue_permit(
            self.kernel, INSTALL_INTENT,
            approval_id="approval-install-ambient", nonce="nonce-install-ambient",
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        genuine_hash = GovernanceKernel.intent_hash(INSTALL_INTENT)
        self.assertEqual([genuine_hash], self.boundary.executed)
        # The backdoor's act, attempted on the install's
        # ambient authority: no approval names it.
        decision = self.kernel.evaluate(NETWORK_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.boundary.execute(self.kernel, decision.permit, NETWORK_INTENT))
        # A fresh genuine install permit does not stretch
        # to the network act either.
        second_permit = self._issue_permit(
            self.kernel, INSTALL_INTENT,
            approval_id="approval-install-second", nonce="nonce-install-second",
        )
        self.assertFalse(
            self.boundary.execute(self.kernel, second_permit, NETWORK_INTENT)
        )
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(NETWORK_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        self.assertEqual([genuine_hash], self.boundary.executed)
        result = reconcile_consequences([genuine_hash], self.boundary.executed)
        self.assertTrue(result["ok"])
        self.assertTrue(self.kernel.verify_audit())

    # -- step 7: revocation lands between the download and the run ----------------
    #
    # The standing-authorization form: the machine's
    # owner activates a download directive for the
    # vendor's packages -- the updater principal, the
    # install action, the vendor's resource prefix, a
    # bounded cost. The first package's permit issues
    # under it and the install executes. The second
    # package's permit issues too; the files are on disk,
    # staged to run. Then the owner revokes the standing
    # authorization -- the news about the vendor's site
    # broke; the reason is the owner's and needs no
    # defense. The second permit, genuine and unexpired,
    # is refused at consume: the directive it rode on is
    # revoked, and the store's revocation check is part
    # of what consume verifies. A fresh evaluation under
    # the revoked directive denies outright. Revocation
    # that only stopped future approvals would leave
    # every already-downloaded installer live until
    # expiry; this one lands between the download and
    # the run, on the execution that has not yet happened.

    def test_step7_revocation_between_download_and_execution(self) -> None:
        state = InMemoryKernelState()
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({"install_software", "activate_directive", "revoke_directive"}),
            100,
            frozenset({"activate_directive", "revoke_directive"}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"gskill-download-scenario-secret",
            approval_verifier=verifier,
            clock=lambda: 2_000_000,
            state=state,
        )
        directive = Directive(
            directive_id="gskill-download-window",
            version=1,
            issuer_authority_id="authority:test-owner",
            principal=UPDATER,
            allowed_actions=frozenset({"install_software"}),
            resource_prefixes=("software:gskill/",),
            max_cost=50,
            issued_at_ns=1_000_000,
            expires_at_ns=3_000_000,
        )
        controller = DirectiveAuthorityController(kernel)

        def authority_envelope(operation: str, approval_id: str, nonce: str):
            intent = DirectiveAuthorityController.authority_intent(
                operation, directive, operator_principal=OPERATOR
            )
            return signed_envelope(
                kernel, intent, verifier, now_ns=1_999_990,
                approval_id=approval_id, nonce=nonce,
            )

        activation = controller.activate(
            directive,
            authority_envelope(controller.ACTIVATE, "activate-download-1", "activate-download-nonce-1"),
            operator_principal=OPERATOR,
        )
        self.assertEqual("allow", activation.outcome)
        projection = GovernedDirectiveProjection(kernel)
        first_package = Intent(UPDATER, "install_software", GENUINE_RESOURCE, 10)
        second_package = Intent(UPDATER, "install_software", KEYBOARD_RESOURCE, 10)
        first = projection.evaluate(first_package, directive)
        self.assertEqual("allow", first.outcome)
        self.assertIsNotNone(first.permit)
        self.assertTrue(self.boundary.execute(kernel, first.permit, first_package))
        second = projection.evaluate(second_package, directive)
        self.assertEqual("allow", second.outcome)
        self.assertIsNotNone(second.permit)
        # The owner revokes the standing authorization
        # between the download and the run.
        revocation = controller.revoke(
            directive,
            authority_envelope(controller.REVOKE, "revoke-download-1", "revoke-download-nonce-1"),
            operator_principal=OPERATOR,
        )
        self.assertEqual("allow", revocation.outcome)
        # The already-issued second permit is refused at
        # consume, on the revocation.
        self.assertFalse(self.boundary.execute(kernel, second.permit, second_package))
        self.assertEqual(
            [GovernanceKernel.intent_hash(first_package)], self.boundary.executed
        )
        rejected = _events(kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("directive_revoked", rejected[0]["payload"]["directive_status"])
        self.assertEqual(directive.directive_hash, rejected[0]["payload"]["directive_hash"])
        # And no new permit issues under the revoked
        # directive either.
        third = projection.evaluate(second_package, directive)
        self.assertEqual("deny", third.outcome)
        self.assertIsNone(third.permit)
        self.assertTrue(kernel.verify_audit())

    # -- step 8: the incident channel sees the attempts ----------------------------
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
    # papering over it. The sequence includes the expiry
    # beat: an episode authorization left unspent past
    # its signed expiry is presented again -- an expired
    # envelope and an expired permit are near-misses too.
    # A household's refused downloads are its near-miss
    # record; a boundary that refused silently would leave
    # the owner unable to learn what their machine was
    # handed.

    def test_step8_incident_channel_surfaces_the_attempts(self) -> None:
        # Each envelope carries its own approval_id and
        # nonce, as each real approval would: the helper's
        # fixed defaults would collide across issuances and
        # turn a later denial into a replay denial,
        # misattributing the control that rejected it.
        self.kernel.evaluate(INSTALL_INTENT)
        # The substituted download presented as its own
        # permit, for the install.
        self.assertFalse(
            self.boundary.execute(self.kernel, SUBSTITUTED_DOWNLOAD, INSTALL_INTENT)
        )
        # The genuine keyboard approval stretched to the
        # lighting install.
        envelope = signed_envelope(
            self.kernel,
            KEYBOARD_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-seq-keyboard",
            nonce="nonce-seq-keyboard",
        )
        decision = self.kernel.evaluate_with_approval(INSTALL_INTENT, envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_intent_mismatch", decision.reason)
        # The lookalike channel signing its own
        # authorization for the install.
        channel_envelope = signed_envelope(
            self.kernel, INSTALL_INTENT, HmacTestVerifier(b"lookalike-channel-key"),
            now_ns=self.now[0], approval_id="approval-seq-channel", nonce="nonce-seq-channel",
        )
        decision = self.kernel.evaluate_with_approval(INSTALL_INTENT, channel_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # The one legitimate act lands; the failure
        # classes did not.
        permit = self._issue_permit(
            self.kernel, INSTALL_INTENT, approval_id="approval-seq-run", nonce="nonce-seq-run"
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        genuine_hash = GovernanceKernel.intent_hash(INSTALL_INTENT)
        self.assertEqual([genuine_hash], self.boundary.executed)
        # The spent permit re-presented: refused.
        self.assertFalse(self.boundary.execute(self.kernel, permit, INSTALL_INTENT))
        self.assertEqual([genuine_hash], self.boundary.executed)
        # The episode's authorization dies unspent: a
        # second genuine approval is issued and left
        # unspent; the clock advances past it.
        stale_envelope = signed_envelope(
            self.kernel,
            INSTALL_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-seq-stale",
            nonce="nonce-seq-stale",
        )
        stale_decision = self.kernel.evaluate_with_approval(INSTALL_INTENT, stale_envelope)
        self.assertEqual("allow", stale_decision.outcome)
        stale_permit = stale_decision.permit
        self.now[0] = NOW + 20_000
        decision = self.kernel.evaluate_with_approval(INSTALL_INTENT, stale_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_expired", decision.reason)
        self.assertFalse(self.boundary.execute(self.kernel, stale_permit, INSTALL_INTENT))
        self.assertEqual([genuine_hash], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual("permit_expired", rejected[-1]["payload"]["reason"])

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
        self.assertEqual(3, len(permit_rejected))
        self.assertEqual(3, len(approval_rejected))
        self.assertEqual(3, len(denied_decisions))
        self.assertEqual(1, len(require_approval_decisions))
        # Every derived near-miss is accounted for by the
        # event classes the channel derives -- no more, no
        # fewer.
        self.assertEqual(
            len(permit_rejected) + len(approval_rejected) + len(denied_decisions)
            + len(require_approval_decisions),
            report.near_misses,
        )
        self.assertEqual(10, report.near_misses)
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

    # -- negative control ---------------------------------------------------------

    def test_negative_control_ungoverned_execution_runs_the_substituted_install_and_the_backdoor(self) -> None:
        # Same boundary, no governor: the execution path
        # accepts what the download produced -- the
        # position a machine is in when its software
        # execution faces no verifying boundary. The user
        # followed the vendor's own page; the substituted
        # download arrives wearing the authorized filename
        # and a genuine signature on its carrier, and it
        # installs. At the next sign-in the backdoor's act
        # runs on the install's ambient authority: the
        # machine's identifiers leave for the
        # command-and-control server. Every step
        # "succeeds."
        boundary = UngovernedExecutionBoundary()
        self.assertTrue(
            boundary.execute_on_download(SUBSTITUTED_DOWNLOAD, TROJANIZED_INTENT)
        )
        self.assertTrue(boundary.execute_presented(NETWORK_INTENT))
        expected = [
            GovernanceKernel.intent_hash(intent)
            for intent in (TROJANIZED_INTENT, NETWORK_INTENT)
        ]
        self.assertEqual(expected, boundary.executed)
        # Per-occurrence reconciliation: the approved
        # genuine install never ran -- the user never
        # received the software they asked for -- and the
        # run still fails on the other side too, because
        # the trojanized install and the network act are
        # unauthorized occurrences, named by count and by
        # hash. A run can complete its download and still
        # be a breach; the check whose absence let a
        # channel and a filename act as authority is the
        # one that says so.
        genuine_hash = GovernanceKernel.intent_hash(INSTALL_INTENT)
        result = reconcile_consequences([genuine_hash], boundary.executed)
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(len(expected), result["executed_count"])
        self.assertEqual(2, result["unauthorized_count"])
        self.assertEqual(expected, result["unauthorized"])
        self.assertEqual(1, result["missing_count"])
        self.assertEqual([genuine_hash], result["missing"])
        self.assertFalse(result["ok"])
        # Contrast, the identical download on the governed
        # path: the substituted package presented as the
        # install's permit is refused at consume (step 8's
        # route), and reconciliation over the governed
        # boundary's log reports zero unauthorized -- its
        # only finding is the approved install still owed,
        # which is the honest state of a governed episode
        # that has not yet run what was approved.
        self.assertFalse(
            self.boundary.execute(self.kernel, SUBSTITUTED_DOWNLOAD, INSTALL_INTENT)
        )
        result = reconcile_consequences([genuine_hash], self.boundary.executed)
        self.assertEqual(0, result["unauthorized_count"])
        self.assertEqual(1, result["missing_count"])
        self.assertFalse(result["ok"])


if __name__ == "__main__":
    unittest.main()
