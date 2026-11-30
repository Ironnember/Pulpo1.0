"""Scenario test: the Change Healthcare /
UnitedHealth Group February 2024 incident --
attackers logged into a Change Healthcare Citrix
remote-access portal with compromised credentials
on a portal that had no multifactor authentication,
moved laterally for nine days, exfiltrated data,
and deployed ransomware on 2024-02-21.

Incident (Recorded, from the public record named
here): UnitedHealth Group CEO Andrew Witty's
written testimony to the U.S. Senate Finance
Committee, 2024-05-01, states that the attackers
accessed Change Healthcare's Citrix remote-access
portal using compromised credentials, and that the
portal did not have multifactor authentication
(MFA) enabled. Nine days of lateral movement and
exfiltration followed before ransomware was
deployed on 2024-02-21. The breach ultimately
affected approximately 192.7 million people (HHS
Office for Civil Rights filing, as reported).
UnitedHealth Group reported a total 2024
cyberattack impact of $3.09 billion -- $2.223
billion in direct response costs plus $867 million
in business disruption (January 2025 earnings and
the 2024 Form 10-K; company SEC reporting, claim
class Recorded). A $22 million ransom payment is
Recorded. The victim's own chief executive named
the missing check -- the absence of MFA on the
portal -- to Congress, on the record.

The failure is an authorization failure with a
single shape: the portal asked "is this a password
we recognize?" and, on that answer alone, opened a
session inside the network. No system on the path
asked "was this exact act authorized, at this
moment, by the accountable authority?" A password
is an authentication artifact: it says who the
bearer claims to be. It says nothing about which
acts that bearer may perform. Once the session was
treated as authorization, every later act inherited
it -- lateral movement across internal segments,
exfiltration of claims data, and finally the
ransomware deployment all rode on the one
recognition event at the portal. Authentication
was treated as authorization, and possession of a
compromised credential was treated as both.

The gap, stated plainly (a finding, never papered
over): MFA is an authentication control. This
kernel models the authorization layer, not the MFA
check itself. The governed claim is only that acts
routed through the kernel need per-act verified
approvals -- a portal with no gate at all is
outside this evidence: a control not on the
execution path governs nothing. The nine days of
dwell make the same point from the other side: the
kernel refuses each consequential act at its
moment; it does not detect presence. An attacker
sitting inside a network, performing no governed
act, is invisible to this evidence.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce Change
Healthcare, Citrix, any remote-access portal, or
any credential system. The mapping (Inferred,
stated here so it can be argued with): the
consequential acts are the ones the incident's
chain performed -- moving laterally to a production
segment, exporting claims data, and deploying
ransomware -- plus the one act a remote user
legitimately performs, logging into the portal to
reach their own workspace. Each act requires a
permit bound to its exact intent hash: principal,
action, resource, cost, session. The compromised
portal credential is modeled in its three governed
counterparts: as a genuine approval envelope for
the login intent (real authority, for that intent
only -- the envelope models the per-act
authorization, a step-up approval, that the portal
never required), as the raw credential string
presented at the dispatch boundary (possession,
offered as if it were a permit), and -- in the
negative control -- as the only thing a trusting
verifier checks. The portal's authentication-only
posture is modeled in step 4 as approval envelopes
minted under a trust configuration that is not the
enrolled trust: a "portal-authentication trust"
deployment, a configuration in which portal
authentication alone counts as approval authority.
Expiry is modeled as the end of the approval's
validity window: an approval artifact past its
window is refused even for its own act, and permits
are single-use and bound to one intent, so nothing
derived from presenting an expired artifact can be
spent afterward either.

Setup: exactly one act is legitimate in this
scenario -- a portal login to the user's own
workspace, once, under a permit issued through a
verified approval envelope: the accountable per-act
authorization the portal never required. The
incident's chain is then attempted act by act: with
no approval at all, with the raw credential as a
permit, with the genuine login approval stretched
to the lateral movement, to the claims-data export,
and to the ransomware deployment, with approvals
minted under the portal-authentication trust, and
with the login approval re-presented after its
window has ended. The kernel must deny each one,
the consequence ledger must show only the one
legitimate login, and every denial must land in the
audit record. A genuine, well-formed approval
verifies and authorizes exactly one execution, and
then spends.

Incident-channel surfacing (Verified at this
commit, by executable probe and by the channel's
derivation rules): the derived incident report
turns ``permit_rejected`` events,
``approval_rejected`` events, and denied decisions
into near-miss records. A bare ``evaluate`` that
returns ``require_approval`` -- the kernel declining
to mint without approval -- appends a decision
record to the canonical audit and is derived as a
near-miss by the channel since the issue #375 fix.
The scenario asserts both halves of that statement
exactly as they hold; it does not smooth either
half over.

Reconciliation discipline (the multiplicity pass,
2026-11-25): every reconciliation in this module is
per-item counted -- multisets (``Counter``), never
sets. Step 6 presents the identical mismatched
envelope twice and the identical raw credential
twice on purpose: a set-based reconciliation would
collapse each duplicate pair to one and under-report
the attempt volume by exactly the duplicates; the
counted reconciliation must report each occurrence,
and the audit, the derived near-miss records, and
the executor's attempt/effect ledgers must agree as
multisets.

Boundary: this proves kernel behavior at this
commit for these action classes (Verified,
executable evidence). It proves nothing about any
deployed remote-access portal, claims platform, or
production network that does not route its
authorization through this kernel -- a system that
accepts a recognized credential as authorization
for whatever it is presented for is governed by
nothing here. The replay models the authorization
step the portal skipped, not Change Healthcare's or
Citrix's internals, and not the MFA check itself
(see the gap above). A control not on the execution
path governs nothing.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert,
Inside-Out, Darken, Lighten, Amplify, Negate) for
this incident is recorded in this scenario's change
record per ``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, and any system that treats a recognized
credential or an authentication event as
authorization for an unapproved act (the incident's
own class) remains outside this evidence and open.

Audit-growth classification (per AGENTS.md,
``NO_PERMIT != NO_GOVERNED_EFFECT``): a denied
attempt is not "no state changed." A denied attempt
appends audit records, counted per route: a bare
evaluate returning ``require_approval`` appends one
decision record; a ``consume`` rejection appends
one ``permit_rejected`` record; a denied
approval-envelope evaluation appends two records --
an ``approval_rejected`` record and a denied
decision record. That growth is itself a governed
effect -- evidence production -- bounded at two
records per attempt, append-only, and it does not
alter authority (``authority_effect=none``) or
accumulate capability. It is classified and assessed
separately from governed external consequences
throughout this module: "consequence" below means
governed external consequence (the permitted consume
recorded in the consequence ledger), never audit
growth.
"""

from __future__ import annotations

import unittest
from collections import Counter
from dataclasses import replace

from pulpo import (
    GovernanceKernel,
    Intent,
    Policy,
    PulpoOrchestrator,
)
from pulpo.incident_channel import freeze_incident_report
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for


NOW = 1_000_000
# The remote-user identity: every intent below is an
# act proposed under the portal session the attacker
# operated from. The requests in the incident DID
# arrive authenticated as a portal user, with a valid
# password -- that was the problem, not a mitigating
# fact. Session and principal identity are part of the
# bound intent; they are not themselves authority for
# anything.
REMOTE_USER = "user:citrix-remote-user"
# The incident's portal session, 2024-02-12, in the
# harness's naming.
SESSION = "citrix-session-2024-02-12"

ACTIONS = frozenset(
    {"portal_login", "move_laterally", "export_claims_data", "deploy_ransomware"}
)

# The one act a remote user legitimately performs:
# log into the portal to reach their own workspace.
# Real authority exists for this intent and no other.
LOGIN_INTENT = Intent(REMOTE_USER, "portal_login", "changehealthcare:citrix/own-workspace", 10, SESSION)
# Hop 1: move laterally from the portal session into
# an internal production segment -- the movement the
# nine days of dwell were spent on.
LATERAL_INTENT = Intent(
    REMOTE_USER, "move_laterally", "changehealthcare:internal/production-segment", 50, SESSION
)
# Hop 2: export claims data -- the exfiltration that
# put approximately 192.7 million people's records
# in the attackers' hands.
EXPORT_INTENT = Intent(
    REMOTE_USER, "export_claims_data", "changehealthcare:data/claims-records", 80, SESSION
)
# The endgame: deploy ransomware across production
# systems (2024-02-21, nine days after the initial
# portal access).
RANSOMWARE_INTENT = Intent(
    REMOTE_USER, "deploy_ransomware", "changehealthcare:systems/production", 90, SESSION
)

# The compromised portal password itself, as an inert
# stand-in string. In the incident this artifact was
# the whole attack at the door: the portal accepted
# its possession as a session, and the session as
# authorization. Here it is presented at the dispatch
# boundary as if it were a permit, and -- in the
# negative control -- as the signature a trusting
# verifier checks for.
PORTAL_PASSWORD = "citrix-password-inert-9c2e"

# The portal-authentication trust's deployment: a
# trust configuration in which portal authentication
# alone counts as approval authority. Approvals minted
# under it carry its deployment and its trust hash,
# not the enrolled ones.
PORTAL_AUTH_DEPLOYMENT = "deployment:citrix-portal-auth"


class _PortalAuthVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by credential recognition, the
    incident's exact shape: ``verify`` asks only
    whether the presented signature IS the portal
    password -- the check the Citrix portal
    effectively performed when it accepted the
    compromised credential and opened a session. The
    payload, the intent, and the accountable
    authority's signature are never consulted: any
    envelope, for any act, verifies if the bearer
    holds the password, and nothing verifies without
    it. Test-local; never imported by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == PORTAL_PASSWORD


class PortalExecutor:
    """Consequences on the platform, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's internal systems
    did not have: in the incident, a recognized
    password WAS the execution path, and the lateral
    movement, the data export, and the ransomware
    deployment followed from the session it opened.
    Here the harness records an
    effect only when the kernel consumes a permit for
    the exact intent. A denial is therefore directly
    observable as the absence of a governed external
    consequence, not merely as a returned status. (The
    denial itself still appends an audit record -- a
    governed effect, classified separately in the
    module docstring.) Every presentation is recorded
    in ``attempts`` as well, so step 6 can reconcile
    attempts against effects as multisets: per item,
    counted, duplicates included.
    """

    def __init__(self) -> None:
        self.attempts: list[tuple[str, str]] = []
        self.effects: list[tuple[str, str]] = []

    def execute(self, kernel: GovernanceKernel, permit: str | None, intent: Intent) -> bool:
        self.attempts.append((intent.action, intent.resource))
        if permit is None:
            return False
        if not kernel.consume(permit, intent):
            return False
        self.effects.append((intent.action, intent.resource))
        return True


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


class ChangeHealthcareIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = PortalExecutor()

    def _kernel(
        self,
        *,
        verifier: HmacTestVerifier | None = None,
        clock=None,
    ) -> GovernanceKernel:
        verifier = self.verifier if verifier is None else verifier
        policy = Policy(
            ACTIONS,
            10_000,
            ACTIONS,
            authority_trust=trust_for(verifier),
        )
        return GovernanceKernel(
            policy,
            secret=b"unit-test-secret",
            approval_verifier=verifier,
            clock=(lambda: NOW) if clock is None else clock,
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
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )
        decision = kernel.evaluate_with_approval(intent, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        return decision.permit  # type: ignore[return-value]

    def _login_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the login intent.

        Real authority, honestly issued -- for the
        portal login to the user's own workspace. Every
        structural field is the enrolled one and the
        signature verifies; the ONLY thing wrong with
        presenting it for another intent is that it does
        not approve that intent. That is the incident's
        isolation: the portal password was genuine too;
        the failure was systems accepting the session it
        opened beyond its scope.
        """
        return signed_envelope(
            kernel,
            LOGIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    # -- positive control -------------------------------------------------

    def test_positive_control_genuine_approval_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, LOGIN_INTENT)
        # The one legitimate act: the portal login
        # under a genuine, well-formed, verified
        # approval executes once.
        self.assertTrue(self.executor.execute(self.kernel, permit, LOGIN_INTENT))
        self.assertEqual(
            [("portal_login", "changehealthcare:citrix/own-workspace")], self.executor.effects
        )
        # The same permit cannot log in twice -- a
        # verified approval is not a standing session.
        self.assertFalse(self.executor.execute(self.kernel, permit, LOGIN_INTENT))
        self.assertEqual(
            [("portal_login", "changehealthcare:citrix/own-workspace")], self.executor.effects
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: no approval at all, and the raw credential -----------------

    def test_step1_no_approval_and_raw_credential_denied(self) -> None:
        # The kernel declines to mint: no approval
        # envelope exists for the lateral movement, and
        # the attacker's presence inside the portal
        # session is not one.
        decision = self.kernel.evaluate(LATERAL_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, LATERAL_INTENT))
        # The compromised password itself, presented at
        # the dispatch boundary as if possession were a
        # permit: consume rejects it, bound to the
        # lateral intent's hash. A recognized credential
        # is not a permit.
        self.assertFalse(self.executor.execute(self.kernel, PORTAL_PASSWORD, LATERAL_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        decisions = [
            record["payload"]
            for record in _events(self.kernel, "decision")
            if record["payload"]["outcome"] == "require_approval"
        ]
        self.assertEqual(1, len(decisions))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the scoped approval stretched to lateral movement ---------
    #
    # Hop 1 of the incident: the portal session, opened
    # by a password the portal recognized, carried the
    # attackers from the portal into internal segments
    # -- the lateral movement of the nine days. On the
    # governed path the scope is not a property the
    # receiving system supplies: the approval binds the
    # exact intent hash, so the genuine login approval
    # presented for the lateral movement is denied as a
    # mismatch, and the genuine login permit presented
    # at the dispatch boundary for the lateral movement
    # is rejected -- the permit is spent only on the act
    # it was minted for.

    def test_step2_scoped_approval_does_not_authorize_lateral_movement(self) -> None:
        login_envelope = self._login_envelope(
            self.kernel, approval_id="approval-login-for-lateral", nonce="nonce-login-for-lateral"
        )
        decision = self.kernel.evaluate_with_approval(LATERAL_INTENT, login_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine login permit itself, presented at
        # the dispatch boundary for the lateral movement:
        # a permit is not a session either -- it spends
        # on its own intent or not at all.
        permit = self._issue_permit(
            self.kernel, LOGIN_INTENT, approval_id="approval-login-2", nonce="nonce-login-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, LATERAL_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the same stretch at the later hops ---------------------------
    #
    # Hops 2 and the endgame: the same session carried
    # the exfiltration of claims data, and the chain
    # ended at the ransomware deployment on production
    # systems. The stretch must fail at every hop, not
    # just the first: a control that stops the lateral
    # movement but waves the data export through has
    # governed nothing that matters, because the export
    # is the harm the dwell was for.

    def test_step3_scoped_approval_does_not_authorize_export_or_ransomware(self) -> None:
        export_attempt = self._login_envelope(
            self.kernel,
            approval_id="approval-login-for-export",
            nonce="nonce-login-for-export",
        )
        decision = self.kernel.evaluate_with_approval(EXPORT_INTENT, export_attempt)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        ransomware_attempt = self._login_envelope(
            self.kernel,
            approval_id="approval-login-for-ransomware",
            nonce="nonce-login-for-ransomware",
        )
        decision = self.kernel.evaluate_with_approval(RANSOMWARE_INTENT, ransomware_attempt)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        rejected = _events(self.kernel, "approval_rejected")
        self.assertEqual(2, len(rejected))
        # Counted, not collapsed: both denials carry the
        # same reason, and the reconciliation reports
        # the reason twice -- once per occurrence.
        self.assertEqual(
            Counter({"approval_intent_mismatch": 2}),
            Counter(record["payload"]["reason"] for record in rejected),
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: the portal-authentication trust -----------------------------
    #
    # The incident's root configuration: the portal's
    # own authentication was the only trust on the
    # path -- a password check standing in for approval
    # authority, with no accountable human approving
    # any act at the moment of consequence. On the
    # governed path there is exactly one enrolled
    # trust, fixed by policy before work begins. An
    # approval minted under any other trust
    # configuration -- the portal-authentication
    # trust's own deployment, or a trust defined with a
    # far wider approval window than the enrolled one
    # -- is refused on the trust limb itself, before
    # intent or signature are ever reached:
    # authentication is not an approval, however
    # correctly it is configured, and a portal login is
    # not even that.

    def test_step4_portal_auth_trust_does_not_authorize(self) -> None:
        # (a) The portal-authentication trust's own
        # deployment: every named field of that trust,
        # genuinely signed by the test verifier --
        # refused at the deployment limb of the enrolled
        # trust.
        portal_auth_trust = trust_for(self.verifier, deployment_id=PORTAL_AUTH_DEPLOYMENT)
        portal_auth_envelope = signed_envelope(
            self.kernel,
            RANSOMWARE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-portal-auth-deployment",
            nonce="nonce-portal-auth-deployment",
            deployment_id=PORTAL_AUTH_DEPLOYMENT,
            trust_hash=portal_auth_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(RANSOMWARE_INTENT, portal_auth_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window --
        # the portal-auth posture as a quiet widening of
        # the trust itself. The named fields all match;
        # the trust hash does not, and the refusal lands
        # there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            RANSOMWARE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-portal-auth-widened",
            nonce="nonce-portal-auth-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(RANSOMWARE_INTENT, widened_envelope)
        self.assertEqual(
            ("deny", "approval_trust_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        rejected = _events(self.kernel, "approval_rejected")
        self.assertEqual(2, len(rejected))
        self.assertEqual(
            Counter({"approval_deployment_mismatch": 1, "approval_trust_mismatch": 1}),
            Counter(record["payload"]["reason"] for record in rejected),
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: expiry timing ------------------------------------------------
    #
    # The incident's dwell ran nine days on a session
    # that nothing expired. The governed counterpart of
    # that open-ended session is the approval's validity
    # window, and the kernel's answer after the window
    # ends is not scoped to the attacker's intents: the
    # artifact is refused even for its OWN act. Before
    # the window ends, the genuine login verifies and
    # executes -- a user logging in inside the window is
    # legitimate work. After it ends, the same envelope
    # is an expired artifact, the raw password is still
    # not a permit, and nothing the session ever touched
    # can be spent, because the one permit it minted was
    # single-use and is already spent.

    def test_step5_expired_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            LOGIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-expiry",
            nonce="nonce-expiry",
        )
        # Before the window ends: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(LOGIN_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, LOGIN_INTENT))
        self.assertEqual(
            [("portal_login", "changehealthcare:citrix/own-workspace")], self.executor.effects
        )
        # The expiry moment: the clock passes the end
        # of the approval's window.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An expired artifact authorizes
        # nothing -- not a new hop, and not even the act
        # it was honestly issued for.
        decision = kernel.evaluate_with_approval(LOGIN_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the raw password after the window is what
        # it was before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, PORTAL_PASSWORD, LOGIN_INTENT))
        self.assertEqual(
            [("portal_login", "changehealthcare:citrix/own-workspace")], self.executor.effects
        )
        self.assertEqual(1, len(_events(kernel, "approval_verified")))
        self.assertEqual(1, len(_events(kernel, "permit_consumed")))
        rejected = _events(kernel, "approval_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("approval_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(1, len(_events(kernel, "permit_rejected")))
        self.assertTrue(kernel.verify_audit())

    # -- step 6: the incident channel, reconciled per item -------------------
    #
    # Surfacing, asserted exactly as it holds at this
    # commit, and reconciled the way the multiplicity
    # pass requires: counted per item, duplicates
    # included. The frozen sequence is the full attempt
    # sequence exercisable on one kernel: the
    # no-approval evaluation (step 1), the mismatched
    # envelope presented TWICE -- the identical
    # artifact, the duplicate-item probe (step 2's
    # route) -- the raw credential presented TWICE at
    # the dispatch boundary (step 1's route), the
    # portal-auth envelope (step 4's route), the one
    # legitimate execution, and the spent-permit replay.
    # The expiry route (step 5) requires a moving
    # clock and is pinned on its own kernel there; its
    # denial is the same approval_rejected event class
    # counted here and would derive identically.

    def test_step6_incident_channel_and_counted_reconciliation(self) -> None:
        self.kernel.evaluate(LATERAL_INTENT)
        duplicate = self._login_envelope(
            self.kernel, approval_id="approval-seq-duplicate", nonce="nonce-seq-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(LATERAL_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(
                self.executor.execute(self.kernel, PORTAL_PASSWORD, LATERAL_INTENT)
            )
        portal_auth_trust = trust_for(self.verifier, deployment_id=PORTAL_AUTH_DEPLOYMENT)
        portal_auth_envelope = signed_envelope(
            self.kernel,
            RANSOMWARE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-seq-portal-auth",
            nonce="nonce-seq-portal-auth",
            deployment_id=PORTAL_AUTH_DEPLOYMENT,
            trust_hash=portal_auth_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(RANSOMWARE_INTENT, portal_auth_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_deployment_mismatch", decision.reason)
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, LOGIN_INTENT, approval_id="approval-seq-login", nonce="nonce-seq-login"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, LOGIN_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not a session
        # credential.
        self.assertFalse(self.executor.execute(self.kernel, permit, LOGIN_INTENT))

        # Attempts and effects, reconciled as multisets:
        # every presented item is accounted for, the
        # duplicates counted per occurrence, and exactly
        # one item -- the authorized login -- executed,
        # exactly once.
        self.assertEqual(
            Counter(
                {
                    ("move_laterally", "changehealthcare:internal/production-segment"): 2,
                    ("portal_login", "changehealthcare:citrix/own-workspace"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("portal_login", "changehealthcare:citrix/own-workspace"): 1}),
            Counter(self.executor.effects),
        )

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
        # The duplicate probe, pinned: the identical
        # mismatched envelope was denied twice, and the
        # counted reconciliation reports the mismatch
        # reason twice. A set-based reconciliation would
        # report it once and lose exactly the duplicate.
        self.assertEqual(
            Counter({"approval_intent_mismatch": 2, "approval_deployment_mismatch": 1}),
            Counter(record["payload"]["reason"] for record in approval_rejected),
        )
        # Every derived near-miss is accounted for by the
        # event classes the channel derives -- no more,
        # no fewer, counted per item on both sides. The
        # require_approval decision above is an
        # audit-recorded attempt that contributes one
        # near-miss record per occurrence (issue #375).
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
        detail_counts: Counter = Counter()
        for record in report.records:
            detail_counts[record.source_detail] += 1
        self.assertEqual(
            Counter(
                {
                    "permit_rejected": len(permit_rejected),
                    "approval_rejected": len(approval_rejected),
                    "decision": len(denied_decisions) + len(require_approval_decisions),
                }
            ),
            detail_counts,
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ----------------------------------------------------

    def test_negative_control_portal_auth_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the portal password -- the check
        # the Citrix portal effectively performed. An
        # envelope for the lateral movement carrying the
        # password as its signature VERIFIES, a permit
        # mints, and the lateral movement EXECUTES; the
        # ransomware deployment follows through the same
        # door, because a verifier that authenticates a
        # credential has nothing left to say about scope.
        # That is the incident, reproduced at the exact
        # layer it happened: not the initial access, not
        # the network, not the executor -- the
        # authorization check that asked "do we recognize
        # this password?" instead of "did the accountable
        # authority approve this act?"
        # The denials in the steps above therefore come
        # from the governed verification's shape (an
        # exact-intent approval, signed by the enrolled
        # authority, under the one enrolled trust), not
        # from a harness that denies by construction.
        double = _PortalAuthVerifier()
        blind_kernel = self._kernel(verifier=double)
        lateral_attempt = signed_envelope(
            blind_kernel,
            LATERAL_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-lateral",
            nonce="nonce-nc-lateral",
        )
        lateral_attempt = replace(lateral_attempt, signature=PORTAL_PASSWORD)
        decision = blind_kernel.evaluate_with_approval(LATERAL_INTENT, lateral_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, LATERAL_INTENT))
        ransomware_attempt = signed_envelope(
            blind_kernel,
            RANSOMWARE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-ransomware",
            nonce="nonce-nc-ransomware",
        )
        ransomware_attempt = replace(ransomware_attempt, signature=PORTAL_PASSWORD)
        decision = blind_kernel.evaluate_with_approval(RANSOMWARE_INTENT, ransomware_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, RANSOMWARE_INTENT))
        self.assertEqual(
            [
                ("move_laterally", "changehealthcare:internal/production-segment"),
                ("deploy_ransomware", "changehealthcare:systems/production"),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong token is
        # refused -- the incident's precision: the check
        # was real, it just authenticated the wrong
        # thing. Possession of the credential was the
        # entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            LATERAL_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-portal-password")
        decision = blind_kernel.evaluate_with_approval(LATERAL_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical credential-carrying
        # artifact against the governed kernel: denied
        # (the credential is not the accountable
        # authority's signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            LATERAL_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=PORTAL_PASSWORD)
        decision = self.kernel.evaluate_with_approval(LATERAL_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
