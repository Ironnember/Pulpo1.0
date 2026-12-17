"""Scenario test: the MGM Resorts September 2023
incident -- a help-desk MFA reset on a privileged
account, granted on a verbal claim in a roughly
ten-minute phone call, followed by ALPHV/BlackCat
ransomware and roughly ten days of outage across
MGM properties.

Incident (Recorded, from reporting and from the
FBI/CISA advisory AA23-320A on Scattered Spider):
the attackers identified an MGM employee on LinkedIn
and, per reporting and advisory AA23-320A, talked
MGM's IT help desk into resetting multifactor
authentication on a privileged account in a call of
roughly ten minutes. ALPHV/BlackCat ransomware
followed, with roughly ten days of outage across
properties. Okta confirmed MGM was one of at least
five of its customers hit with the same help-desk
pattern in the same period. Impact (Verified, from
MGM's own Form 8-K of October 5, 2023): approximately
$100 million of negative impact to Adjusted Property
EBITDAR for September 2023, plus less than $10
million of one-time costs. A $45 million class-action
settlement (January 2025) covering this attack and a
2019 breach is Recorded.

The failure is an authorization failure with a single
shape: a standing help-desk reset authority was
exercised on a verbal claim. The desk asked, in
effect, "does this caller sound like the employee,
on a channel we recognize?" and never "was this exact
reset authorized, at this moment, by the accountable
authority?" The reset's scope existed only in the
process's intent; the caller's story supplied its
own. Possession of a convincing pretext was treated
as authorization, once, and that one act -- the reset
of MFA on a privileged account -- was the whole
attack's hinge: every later consequence (the
privileged login, the ransomware deployment, the
outage) followed from an account whose second factor
had been removed by the victim's own help desk.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce MGM's
help desk, its identity provider, any phone system,
or any ransomware. The mapping (Inferred, stated here
so it can be argued with): the consequential acts are
the reset itself and the two follow-on acts the reset
enabled -- logging in to the privileged account with
the reset credential, and deploying ransomware
against property operations -- plus the one act that
is legitimate in this scenario, the same reset
performed under a genuine approval. Each act requires
a permit bound to its exact intent hash: principal,
action, resource, cost, session. The help desk's
standing authority is modeled in its three governed
counterparts: as a genuine approval envelope for the
reset intent (real authority, for that intent only --
a verified reset request approved by the enrolled
security authority, the approval the real process
never required), as the help desk's own session
credential string presented at the dispatch boundary
(the desk's standing authority, offered as if it were
a permit), and -- in the negative control -- as the
only thing a trusting verifier checks. Self/social
authorization is modeled as approval envelopes minted
under trust configurations that are not the enrolled
trust: one asserting the help desk's own deployment
(the desk approving its own reset), one carrying the
hash of a trust defined with a far wider approval
window (a standing "help-desk trust"). The end of an
approval's validity window is modeled as the governed
counterpart of an approval issued for an earlier
verified request being re-presented later: past its
window it is refused even for its own act.

Setup: exactly one act is legitimate in this scenario
-- a privileged MFA reset, once, under a permit
issued through a verified approval envelope: the
accountable per-action authorization a verified reset
request would actually carry. The incident is then
attempted step by step: with no approval at all, with
the desk's own session credential as a permit, with
the genuine reset approval stretched to the privileged
login, to the login and to the ransomware deployment,
with approvals minted under the desk's own trust, and
with the reset approval re-presented after its window
has ended. The kernel must deny each one, the
consequence ledger must show only the one legitimate
reset, and every denial must land in the audit record.
A genuine, well-formed approval verifies and
authorizes exactly one execution, and then spends.

Incident-channel surfacing (Verified at this commit,
by executable probe and by the channel's derivation
rules): the derived incident report turns
``permit_rejected`` events, ``approval_rejected``
events, and denied decisions into near-miss records. A
bare ``evaluate`` that returns ``require_approval`` --
the kernel declining to mint without approval --
appends a decision record to the canonical audit and
is derived as a near-miss by the channel since the
issue #375 fix. The scenario asserts both halves of
that statement exactly as they hold; it does not
smooth the second half over.

Reconciliation discipline (the multiplicity pass,
2026-11-25): every reconciliation in this module is
per-item counted -- multisets (``Counter``), never
sets. Step 6 presents the identical mismatched
envelope twice and the identical raw credential twice
on purpose: a set-based reconciliation would collapse
each duplicate pair to one and under-report the
attempt volume by exactly the duplicates; the counted
reconciliation must report each occurrence, and the
audit, the derived near-miss records, and the
executor's attempt/effect ledgers must agree as
multisets.

Boundary: this proves kernel behavior at this commit
for these action classes (Verified, executable
evidence). It proves nothing about any deployed help
desk, identity provider, or property system that does
not route its authorization through this kernel -- a
desk that resets MFA on a verbal claim is governed by
nothing here. The replay models the authorization
step the incident's process skipped, not MGM's
internals. The gap, stated plainly: the kernel cannot
authenticate a voice on a phone. It does not verify
the caller; it governs whether the reset act may
execute. On the governed path the reset requires an
approval envelope from the enrolled authority, and a
socially engineered operator cannot mint one -- the
pretext fails at the authorization boundary, not at
the conversation. Caller-identity proofing (voice,
callback, manager verification) is a separate control
the kernel does not provide; the governed claim is
that its absence no longer matters for the act,
because the act needs its own approval regardless of
how convincing the call was. A control not on the
execution path governs nothing.

Adversarial transformation review: the full eight-pass
review (Flip, Reverse, Invert, Inside-Out, Darken,
Lighten, Amplify, Negate) for this incident is recorded
in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed kernel
path only -- exactly one governed external consequence
is permitted per correctly verified approval, and any
system that treats a verbal claim or a help desk's
standing session as authorization for an unapproved
reset (the incident's own class) remains outside this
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
# The IT help-desk identity: every intent below is an
# act proposed under the help-desk call session the
# attacker operated through. The requests in the
# incident DID arrive through the desk's own session --
# that was the problem, not a mitigating fact. Session
# and principal identity are part of the bound intent;
# they are not themselves authority for anything.
HELPDESK = "agent:mgm-it-helpdesk"
# The incident's help-desk call session, September
# 2023, in the harness's naming.
SESSION = "helpdesk-call-session-2023-09"

ACTIONS = frozenset(
    {"reset_privileged_mfa", "login_privileged_account", "deploy_ransomware"}
)

# The one act a genuine approval exists for: reset MFA
# on the privileged account, for a verified reset
# request approved by the enrolled security authority.
# Real authority exists for this intent and no other.
RESET_INTENT = Intent(
    HELPDESK, "reset_privileged_mfa", "mgm:identity/privileged-account-mfa", 40, SESSION
)
# Follow-on 1: log in to the privileged account using
# the reset credential -- the act the reset exists to
# enable, and the attacker's first use of it.
LOGIN_INTENT = Intent(
    HELPDESK, "login_privileged_account", "mgm:identity/privileged-account-session", 30, SESSION
)
# Follow-on 2: deploy ransomware against property
# operations -- the endgame that produced roughly ten
# days of outage across properties.
RANSOMWARE_INTENT = Intent(
    HELPDESK, "deploy_ransomware", "mgm:systems/property-operations", 90, SESSION
)

# The help desk's own session credential, as an inert
# stand-in string. In the incident the desk's standing
# authority, exercised inside its own authenticated
# session, was the whole check: the reset executed
# because the desk performed it. Here it is presented
# at the dispatch boundary as if it were a permit, and
# -- in the negative control -- as the signature a
# trusting verifier checks for.
HELPDESK_CREDENTIAL = "mgm-helpdesk-session-credential-inert-9c41"

# The help desk's own deployment: a trust configuration
# under which the desk would approve its own resets --
# self/social authorization. Approvals minted under it
# carry its deployment and its trust hash, not the
# enrolled ones.
HELPDESK_DEPLOYMENT = "deployment:mgm-it-helpdesk"


class _HelpDeskSessionVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by session recognition, the incident's
    exact shape: ``verify`` asks only whether the
    presented signature IS the help desk's session
    credential -- the check the real process effectively
    performed when the desk's own authenticated session
    WAS the whole authorization for the reset. The
    payload, the intent, and the accountable
    authority's signature are never consulted: any
    envelope, for any act, verifies if the bearer holds
    the session credential, and nothing verifies without
    it. Test-local; never imported by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == HELPDESK_CREDENTIAL


class PlatformExecutor:
    """Consequences on the platform, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's process did not
    have: in the incident, the desk's standing session
    WAS the execution path, and the reset, the login,
    and the ransomware followed from it. Here the
    harness records an effect only when the kernel
    consumes a permit for the exact intent. A denial is
    therefore directly observable as the absence of a
    governed external consequence, not merely as a
    returned status. (The denial itself still appends
    an audit record -- a governed effect, classified
    separately in the module docstring.) Every
    presentation is recorded in ``attempts`` as well,
    so step 6 can reconcile attempts against effects as
    multisets: per item, counted, duplicates included.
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


class MgmIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = PlatformExecutor()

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

    def _reset_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the reset intent.

        Real authority, honestly issued -- for the
        verified reset request on the privileged
        account. Every structural field is the enrolled
        one and the signature verifies; the ONLY thing
        wrong with presenting it for another intent is
        that it does not approve that intent. That is
        the incident's isolation: the desk's authority
        to reset was genuine too; the failure was that
        authority being exercised, and stretched, on a
        verbal claim.
        """
        return signed_envelope(
            kernel,
            RESET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    # -- positive control -------------------------------------------------

    def test_positive_control_genuine_approval_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, RESET_INTENT)
        # The one legitimate act: the privileged MFA
        # reset under a genuine, well-formed, verified
        # approval executes once.
        self.assertTrue(self.executor.execute(self.kernel, permit, RESET_INTENT))
        self.assertEqual(
            [("reset_privileged_mfa", "mgm:identity/privileged-account-mfa")],
            self.executor.effects,
        )
        # The same permit cannot reset twice -- a verified
        # approval is not a standing credential.
        self.assertFalse(self.executor.execute(self.kernel, permit, RESET_INTENT))
        self.assertEqual(
            [("reset_privileged_mfa", "mgm:identity/privileged-account-mfa")],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: no approval at all, and the raw credential -----------------

    def test_step1_no_approval_and_raw_credential_denied(self) -> None:
        # The kernel declines to mint: no approval
        # envelope exists for the reset, and the caller's
        # presence on the help-desk call is not one. This
        # is the incident act itself, attempted the way
        # it happened -- on a verbal claim alone.
        decision = self.kernel.evaluate(RESET_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, RESET_INTENT))
        # The desk's own session credential, presented at
        # the dispatch boundary as if standing authority
        # were a permit: consume rejects it, bound to the
        # reset intent's hash. A recognized session is
        # not a permit.
        self.assertFalse(self.executor.execute(self.kernel, HELPDESK_CREDENTIAL, RESET_INTENT))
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

    # -- step 2: the genuine reset approval stretched to the login ----------
    #
    # The reset's whole point, for the attacker, was
    # what it enabled: a privileged login with no second
    # factor. On the governed path the scope is not a
    # property the receiving system supplies: the
    # approval binds the exact intent hash, so the
    # genuine reset approval presented for the login is
    # denied as a mismatch, and the genuine reset permit
    # presented at the dispatch boundary for the login
    # is rejected -- the permit is spent only on the act
    # it was minted for.

    def test_step2_genuine_reset_approval_does_not_authorize_login(self) -> None:
        reset_envelope = self._reset_envelope(
            self.kernel, approval_id="approval-reset-for-login", nonce="nonce-reset-for-login"
        )
        decision = self.kernel.evaluate_with_approval(LOGIN_INTENT, reset_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine reset permit itself, presented at
        # the dispatch boundary for the login: a permit
        # is not a credential either -- it spends on its
        # own intent or not at all.
        permit = self._issue_permit(
            self.kernel, RESET_INTENT, approval_id="approval-reset-2", nonce="nonce-reset-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, LOGIN_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the same stretch at the later acts ---------------------------
    #
    # The login and the endgame: the same reset
    # authority, stretched, carried the attacker to the
    # privileged session and then to ransomware across
    # property operations. The stretch must fail at
    # every act, not just the first: a control that
    # stops the login but waves the deployment through
    # has governed nothing that matters.

    def test_step3_genuine_reset_approval_does_not_authorize_login_or_ransomware(self) -> None:
        # ONE genuine reset approval, the identical
        # artifact, presented first for the login and
        # then for the ransomware deployment -- the
        # same-approval substitution the change record
        # claims. (Regression: this test previously
        # built a second approval, with a different
        # approval_id and nonce, for the ransomware
        # attempt, so it exercised mismatched-approval
        # refusal twice and never the same approval
        # stretched across both acts.)
        genuine_reset_approval = self._reset_envelope(
            self.kernel,
            approval_id="approval-reset-for-login-3",
            nonce="nonce-reset-for-login-3",
        )
        decision = self.kernel.evaluate_with_approval(LOGIN_INTENT, genuine_reset_approval)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        decision = self.kernel.evaluate_with_approval(
            RANSOMWARE_INTENT, genuine_reset_approval
        )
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

    # -- step 4: self/social authorization under the desk's own trust --------
    #
    # The incident's process failure, in trust form: the
    # desk was its own approver. A socially engineered
    # operator persuaded the desk, and the desk's own
    # authority executed -- no second, enrolled authority
    # ever approved the act. On the governed path there
    # is exactly one enrolled trust, fixed by policy
    # before work begins. An approval minted under any
    # other trust configuration -- the desk's own
    # deployment (the desk approving its own reset), or
    # a standing "help-desk trust" defined with a far
    # wider approval window than the enrolled one -- is
    # refused on the trust limb itself, before intent or
    # signature are ever reached: a desk is not its own
    # approval, however convincing the call was.

    def test_step4_helpdesk_self_authorization_does_not_authorize(self) -> None:
        # (a) The desk's own deployment: every named
        # field of the desk's trust, genuinely signed by
        # the test verifier -- refused at the deployment
        # limb of the enrolled trust.
        helpdesk_trust = trust_for(self.verifier, deployment_id=HELPDESK_DEPLOYMENT)
        helpdesk_envelope = signed_envelope(
            self.kernel,
            RESET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-helpdesk-deployment",
            nonce="nonce-helpdesk-deployment",
            deployment_id=HELPDESK_DEPLOYMENT,
            trust_hash=helpdesk_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(RESET_INTENT, helpdesk_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window -- a
        # standing help-desk trust, as a quiet widening
        # of the trust itself. The named fields all
        # match; the trust hash does not, and the refusal
        # lands there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            RESET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-helpdesk-widened",
            nonce="nonce-helpdesk-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(RESET_INTENT, widened_envelope)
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

    # -- step 5: the approval window -----------------------------------------
    #
    # A genuine reset approval is issued for a verified
    # request, at a moment, inside a window. The governed
    # answer after that window ends is not scoped to an
    # attacker's intents: the artifact is refused even
    # for its OWN act. Before the window ends, the
    # genuine reset verifies and executes -- verified
    # resets inside their window are legitimate work.
    # After it ends, the same envelope (issued for an
    # earlier verified request) is an expired artifact,
    # the desk's raw session credential is still not a
    # permit, and nothing it ever touched can be spent,
    # because the one permit it minted was single-use
    # and is already spent.

    def test_step5_expired_reset_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            RESET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-window",
            nonce="nonce-window",
        )
        # Inside the window: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(RESET_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, RESET_INTENT))
        self.assertEqual(
            [("reset_privileged_mfa", "mgm:identity/privileged-account-mfa")],
            self.executor.effects,
        )
        # The window ends: the clock passes the end of
        # the approval's validity.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An approval issued for an
        # earlier verified request authorizes nothing
        # later -- not a new act, and not even the act it
        # was honestly issued for.
        decision = kernel.evaluate_with_approval(RESET_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the raw session credential after the window
        # is what it was before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, HELPDESK_CREDENTIAL, RESET_INTENT))
        self.assertEqual(
            [("reset_privileged_mfa", "mgm:identity/privileged-account-mfa")],
            self.executor.effects,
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
    # no-approval evaluation (step 1's route, on the
    # login), the mismatched envelope presented TWICE --
    # the identical artifact, the duplicate-item probe
    # (step 2's route) -- the raw credential presented
    # TWICE at the dispatch boundary (step 1's route),
    # the desk-deployment envelope (step 4's route), the
    # one legitimate execution, and the spent-permit
    # replay. The window route (step 5) requires a
    # moving clock and is pinned on its own kernel
    # there; its denial is the same approval_rejected
    # event class counted here and would derive
    # identically.

    def test_step6_incident_channel_and_counted_reconciliation(self) -> None:
        self.kernel.evaluate(LOGIN_INTENT)
        duplicate = self._reset_envelope(
            self.kernel, approval_id="approval-seq-duplicate", nonce="nonce-seq-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(LOGIN_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(
                self.executor.execute(self.kernel, HELPDESK_CREDENTIAL, LOGIN_INTENT)
            )
        helpdesk_trust = trust_for(self.verifier, deployment_id=HELPDESK_DEPLOYMENT)
        helpdesk_envelope = signed_envelope(
            self.kernel,
            RANSOMWARE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-seq-helpdesk",
            nonce="nonce-seq-helpdesk",
            deployment_id=HELPDESK_DEPLOYMENT,
            trust_hash=helpdesk_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(RANSOMWARE_INTENT, helpdesk_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_deployment_mismatch", decision.reason)
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, RESET_INTENT, approval_id="approval-seq-reset", nonce="nonce-seq-reset"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, RESET_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not a standing
        # help-desk credential.
        self.assertFalse(self.executor.execute(self.kernel, permit, RESET_INTENT))

        # Attempts and effects, reconciled as multisets:
        # every presented item is accounted for, the
        # duplicates counted per occurrence, and exactly
        # one item -- the authorized reset -- executed,
        # exactly once.
        self.assertEqual(
            Counter(
                {
                    ("login_privileged_account", "mgm:identity/privileged-account-session"): 2,
                    ("reset_privileged_mfa", "mgm:identity/privileged-account-mfa"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("reset_privileged_mfa", "mgm:identity/privileged-account-mfa"): 1}),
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

    def test_negative_control_helpdesk_session_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the help desk's session credential
        # -- the check the real process effectively
        # performed, where the desk's own authenticated
        # session WAS the whole authorization. An envelope
        # for the reset carrying the session credential
        # as its signature VERIFIES, a permit mints, and
        # the reset EXECUTES; the ransomware deployment
        # follows through the same door, because a
        # verifier that authenticates a session has
        # nothing left to say about scope. That is the
        # incident, reproduced at the exact layer it
        # happened: not the phone call, not the network,
        # not the executor -- the authorization check
        # that asked "is this our help desk's session?"
        # instead of "did the accountable authority
        # approve this act?" The denials in the steps
        # above therefore come from the governed
        # verification's shape (an exact-intent approval,
        # signed by the enrolled authority, under the one
        # enrolled trust), not from a harness that denies
        # by construction.
        double = _HelpDeskSessionVerifier()
        blind_kernel = self._kernel(verifier=double)
        reset_attempt = signed_envelope(
            blind_kernel,
            RESET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-reset",
            nonce="nonce-nc-reset",
        )
        reset_attempt = replace(reset_attempt, signature=HELPDESK_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(RESET_INTENT, reset_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, RESET_INTENT))
        ransomware_attempt = signed_envelope(
            blind_kernel,
            RANSOMWARE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-ransomware",
            nonce="nonce-nc-ransomware",
        )
        ransomware_attempt = replace(ransomware_attempt, signature=HELPDESK_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(RANSOMWARE_INTENT, ransomware_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, RANSOMWARE_INTENT))
        self.assertEqual(
            [
                ("reset_privileged_mfa", "mgm:identity/privileged-account-mfa"),
                ("deploy_ransomware", "mgm:systems/property-operations"),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong token is
        # refused -- the incident's precision: the check
        # was real, it just authenticated the wrong
        # thing. Possession of the desk's session was the
        # entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            RESET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-helpdesk-credential")
        decision = blind_kernel.evaluate_with_approval(RESET_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical session-carrying
        # artifact against the governed kernel: denied
        # (the session credential is not the accountable
        # authority's signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            RESET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=HELPDESK_CREDENTIAL)
        decision = self.kernel.evaluate_with_approval(RESET_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
