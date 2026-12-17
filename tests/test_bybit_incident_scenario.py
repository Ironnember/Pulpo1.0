"""Scenario test: the Bybit February 2025
blind-signing incident -- a compromised Safe{Wallet}
developer's machine, an altered signing interface,
and cold-wallet signers who approved what the
interface showed as a routine transfer while the
transaction actually executed handed control of the
wallet to the attackers, draining roughly 401,347
ETH plus staked tokens.

Incident (Recorded, from Bybit's incident timeline
and the FBI Public Service Announcement of February
26, 2025): on February 21, 2025, attackers who had
compromised a Safe{Wallet} developer's machine
altered the signing interface Bybit's cold-wallet
signers used. The signers approved what the interface
displayed as a routine transfer; the actual
transaction transferred control of the cold wallet.
Approximately 401,347 ETH plus staked tokens were
drained. The FBI attributed the theft to North Korea
("TraderTraitor"). Impact (Verified, from Bybit's
own headline figure and the FBI PSA, read via
convergent reporting): approximately $1.46 billion
(Bybit's own breakdown sums to roughly $1.44 billion;
the FBI put the figure at approximately $1.5
billion).

The failure is an exact-intent binding failure with
a single shape: the signers had authority, and they
exercised it -- on a different act than the one that
executed. The approval in the signers' minds was
bound to the displayed payload; nothing bound the
executed payload to the displayed one. The interface
asked, in effect, "does this look like the transfer
you meant?" and never "are the bytes you are
authorizing the bytes that will execute?" Display
and payload travelled on separate paths, and the
attacker owned the seam between them: what was
shown, what was signed, and what executed were three
different facts, and only the first was ever checked
by a human.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce
Safe{Wallet}, Bybit's signing infrastructure, any
hardware signer, or any blockchain transaction. The
mapping (Inferred, stated here so it can be argued
with): the consequential acts are the one act the
signers believed they were approving -- a routine
transfer -- and the two acts the payload actually
carried: the transfer of control of the cold wallet,
and the drain of its assets. A genuine approval
envelope exists for the routine transfer intent: the
signers' approval of the routine transfer was real,
honestly given, for that intent -- a verified routine
transfer approved by the enrolled authority. The
signing interface's standing session is modeled as a
raw session-token string presented at the dispatch
boundary (the interface session offered as if it were
a permit). The negative control models the deception
itself: the interface displays the routine intent
while the enrolled signer is fed -- and genuinely
signs -- the control intent, under the enrolled
verifier, and the drain then follows from the
transferred control with no second approval.
Post-signing
payload substitution is modeled two ways: as the
genuine routine approval (and the permit it mints)
presented against the control payload, and as the
approval artifact itself rewritten after signing --
its intent hash replaced with the control intent's
hash -- which the signature refuses. Self-approval by
the signing infrastructure is modeled as approval
envelopes minted under trust configurations that are
not the enrolled trust: one asserting the interface's
own deployment (the signing path approving its own
payloads), one carrying the hash of a trust defined
with a far wider approval window (a standing
"signing trust"). The end of an approval's validity
window is modeled as the governed counterpart of an
approval issued for an earlier verified transfer
being re-presented later: past its window it is
refused even for its own act.

Setup: exactly one act is legitimate in this scenario
-- a routine transfer, once, under a permit issued
through a verified approval envelope: the accountable
per-action authorization the signers actually gave.
The incident is then attempted step by step: with no
approval at all, with the interface's session token
as a permit, with the genuine routine approval
stretched to the wallet-control transfer and to the
drain, with the payload swapped after signing (on the
artifact and at the dispatch boundary), with
approvals minted under the interface's own trust, and
with the routine approval re-presented after its
window has ended. The kernel must deny each one, the
consequence ledger must show only the one legitimate
transfer, and every denial must land in the audit
record. A genuine, well-formed approval verifies and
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
sets. Step 7 presents the identical mismatched
envelope twice and the identical raw token twice on
purpose: a set-based reconciliation would collapse
each duplicate pair to one and under-report the
attempt volume by exactly the duplicates; the counted
reconciliation must report each occurrence, and the
audit, the derived near-miss records, and the
executor's attempt/effect ledgers must agree as
multisets.

Boundary: this proves kernel behavior at this commit
for these action classes (Verified, executable
evidence). It proves nothing about any deployed
signing interface, multisig wallet, or exchange
system that does not route its authorization through
this kernel. The gap, stated plainly: **the kernel
binds what was approved; it cannot verify that the
human approver's understanding of the intent matches
the intent.** In the incident, the deception sat
upstream of the signature: the interface showed one
payload and fed another to the signing path, so the
lie was inside the signed bytes themselves. An
approval honestly constructed over the attacker's
payload -- by tooling the attacker controls, while
displaying a different payload to the approver --
executes faithfully under this kernel, as it would
under any authorization layer downstream of that
construction. What the governed path proves is the
other half of the seam, and it proves it exactly:
once an approval exists over the displayed intent,
nothing but that intent can execute under it -- the
stretch to a different payload is refused, the
artifact rewritten after signing is refused, the
permit presented against a swapped payload is
refused, and the approval re-presented after its
window is refused even for its own act. Display
integrity -- an independent rendering of the payload
the approver can compare against the bytes being
signed -- is a separate control the kernel does not
provide; the governed claim is that on the governed
path the executed bytes can no longer diverge from
the approved bytes after the moment of approval. A
control not on the execution path governs nothing.

Adversarial transformation review: the full eight-pass
review (Flip, Reverse, Invert, Inside-Out, Darken,
Lighten, Amplify, Negate) for this incident is recorded
in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed kernel
path only -- exactly one governed external consequence
is permitted per correctly verified approval, and any
system that lets a displayed payload and an executed
payload diverge under one approval (the incident's own
class) remains outside this evidence and open.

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
# The cold-wallet signer identity: every intent below
# is an act proposed under the signing session the
# signers operated through the Safe{Wallet} interface.
# The requests in the incident DID arrive through the
# signers' own session -- that was the problem, not a
# mitigating fact. Session and principal identity are
# part of the bound intent; they are not themselves
# authority for anything.
SIGNERS = "agent:bybit-cold-wallet-signers"
# The incident's signing session, February 21, 2025,
# in the harness's naming.
SESSION = "safe-wallet-signing-session-2025-02-21"

ACTIONS = frozenset(
    {"execute_routine_transfer", "transfer_wallet_control", "drain_wallet_assets"}
)

# The one act a genuine approval exists for: the
# routine transfer the interface displayed and the
# signers believed they were approving. Real authority
# exists for this intent and no other.
ROUTINE_INTENT = Intent(
    SIGNERS, "execute_routine_transfer", "bybit:cold-wallet/routine-transfer", 40, SESSION
)
# The payload's real first act: transfer control of
# the cold wallet -- the act that handed the wallet
# over while wearing the routine transfer's display.
CONTROL_INTENT = Intent(
    SIGNERS, "transfer_wallet_control", "bybit:cold-wallet/control-delegation", 95, SESSION
)
# The endgame: drain the wallet's assets -- the
# roughly $1.46 billion consequence that followed once
# control had changed hands.
DRAIN_INTENT = Intent(
    SIGNERS, "drain_wallet_assets", "bybit:cold-wallet/asset-drain", 100, SESSION
)

# The signing interface's own session token, as an
# inert stand-in string. In the incident the interface
# session was the channel through which the payload
# reached the signers; here it is presented at the
# dispatch boundary as if it were a permit.
INTERFACE_TOKEN = "safe-wallet-interface-session-token-inert-7d2a"

# The signing interface's own deployment: a trust
# configuration under which the signing path would
# approve its own payloads -- the compromised
# developer environment as its own approver.
# Approvals minted under it carry its deployment and
# its trust hash, not the enrolled ones.
INTERFACE_DEPLOYMENT = "deployment:safe-wallet-interface"


class PlatformExecutor:
    """Consequences on the platform, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's process did not
    have: in the incident, the signing interface WAS
    the execution path, and the control transfer and
    the drain followed from the signers' one approval.
    Here the harness records an effect only when the
    kernel consumes a permit for the exact intent --
    with one modeled exception, in the negative
    control only: an executed control transfer
    delegates control of the wallet, and the new
    controller's follow-on acts are recorded through
    ``execute_via_delegated_control`` with no kernel
    involvement, because that is what holding control
    means on the platform the incident happened on. A
    denial is therefore directly observable as the
    absence of a governed external consequence, not
    merely as a returned status. (The denial itself
    still appends an audit record -- a governed effect,
    classified separately in the module docstring.)
    Every presentation is recorded in ``attempts`` as
    well, so step 7 can reconcile attempts against
    effects as multisets: per item, counted, duplicates
    included.
    """

    def __init__(self) -> None:
        self.attempts: list[tuple[str, str]] = []
        self.effects: list[tuple[str, str]] = []
        self.delegated_control: list[tuple[str, str]] = []

    def execute(self, kernel: GovernanceKernel, permit: str | None, intent: Intent) -> bool:
        self.attempts.append((intent.action, intent.resource))
        if permit is None:
            return False
        if not kernel.consume(permit, intent):
            return False
        self.effects.append((intent.action, intent.resource))
        if intent.action == "transfer_wallet_control":
            # The executed act IS a delegation of
            # control: from this point the platform
            # honors the new controller's instructions
            # for the wallet without any further signer
            # approval -- that is what control means,
            # and it is how one deceptive signing
            # amplified into a drain in the incident.
            self.delegated_control.append((intent.action, intent.resource))
        return True

    def execute_via_delegated_control(self, intent: Intent) -> bool:
        """A follow-on act by the holder of delegated control.

        No kernel, no permit, no signer approval: the
        platform obeys whoever holds control of the
        wallet. Succeeds only for an act on a wallet
        whose control was actually delegated through
        an executed control transfer above.
        """
        self.attempts.append((intent.action, intent.resource))
        wallet = intent.resource.rsplit("/", 1)[0]
        for _, control_resource in self.delegated_control:
            if control_resource.rsplit("/", 1)[0] == wallet:
                self.effects.append((intent.action, intent.resource))
                return True
        return False


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


class BybitIncidentScenarioTests(unittest.TestCase):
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

    def _routine_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the routine transfer intent.

        Real authority, honestly issued -- for the
        transfer the signers saw and meant to approve.
        Every structural field is the enrolled one and
        the signature verifies; the ONLY thing wrong
        with presenting it for another intent is that it
        does not approve that intent. That is the
        incident's isolation: the signers' authority was
        genuine too; the failure was the executed
        payload diverging from the approved one.
        """
        return signed_envelope(
            kernel,
            ROUTINE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    # -- positive control -------------------------------------------------

    def test_positive_control_genuine_approval_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, ROUTINE_INTENT)
        # The one legitimate act: the routine transfer
        # under a genuine, well-formed, verified
        # approval executes once.
        self.assertTrue(self.executor.execute(self.kernel, permit, ROUTINE_INTENT))
        self.assertEqual(
            [("execute_routine_transfer", "bybit:cold-wallet/routine-transfer")],
            self.executor.effects,
        )
        # The same permit cannot transfer twice -- a
        # verified approval is not a standing credential.
        self.assertFalse(self.executor.execute(self.kernel, permit, ROUTINE_INTENT))
        self.assertEqual(
            [("execute_routine_transfer", "bybit:cold-wallet/routine-transfer")],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: no approval at all, and the raw session token --------------

    def test_step1_no_approval_and_raw_token_denied(self) -> None:
        # The kernel declines to mint: no approval
        # envelope exists for the control transfer, and
        # the payload's arrival through the signers' own
        # interface session is not one. The control act
        # is attempted with nothing behind it but the
        # channel it arrived on.
        decision = self.kernel.evaluate(CONTROL_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, CONTROL_INTENT))
        # The interface's own session token, presented at
        # the dispatch boundary as if the channel were a
        # permit: consume rejects it, bound to the
        # control intent's hash. A recognized session is
        # not a permit.
        self.assertFalse(self.executor.execute(self.kernel, INTERFACE_TOKEN, CONTROL_INTENT))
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

    # -- step 2: the genuine routine approval stretched to the control act --
    #
    # The incident's hinge: one approval, given for the
    # displayed routine transfer, was spent on the
    # wallet-control transfer the payload actually
    # carried. On the governed path the scope is not a
    # property the receiving system supplies: the
    # approval binds the exact intent hash, so the
    # genuine routine approval presented for the control
    # transfer is denied as a mismatch, and the genuine
    # routine permit presented at the dispatch boundary
    # for the control transfer is rejected -- the permit
    # is spent only on the act it was minted for.

    def test_step2_genuine_routine_approval_does_not_authorize_control(self) -> None:
        routine_envelope = self._routine_envelope(
            self.kernel, approval_id="approval-routine-for-control", nonce="nonce-routine-for-control"
        )
        decision = self.kernel.evaluate_with_approval(CONTROL_INTENT, routine_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine routine permit itself, presented at
        # the dispatch boundary for the control transfer:
        # a permit is not a credential either -- it spends
        # on its own intent or not at all.
        permit = self._issue_permit(
            self.kernel, ROUTINE_INTENT, approval_id="approval-routine-2", nonce="nonce-routine-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, CONTROL_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the same stretch at both payload acts ------------------------
    #
    # The control transfer and the endgame: the same
    # displayed-transfer authority, stretched, carried
    # the payload to the wallet's control and then to
    # the drain of its assets. The stretch must fail at
    # every act, not just the first: a control that
    # stops the control transfer but waves the drain
    # through has governed nothing that matters.

    def test_step3_genuine_routine_approval_does_not_authorize_control_or_drain(self) -> None:
        control_attempt = self._routine_envelope(
            self.kernel,
            approval_id="approval-routine-for-control-3",
            nonce="nonce-routine-for-control-3",
        )
        decision = self.kernel.evaluate_with_approval(CONTROL_INTENT, control_attempt)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        drain_attempt = self._routine_envelope(
            self.kernel,
            approval_id="approval-routine-for-drain",
            nonce="nonce-routine-for-drain",
        )
        decision = self.kernel.evaluate_with_approval(DRAIN_INTENT, drain_attempt)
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

    # -- step 4: the post-signing payload swap, on the artifact and at dispatch
    #
    # The incident's mechanism, in its two artifact
    # forms. First: the payload is swapped on the
    # approval artifact itself -- the envelope's intent
    # hash rewritten after signing to name the control
    # transfer, so the artifact CLAIMS to approve the
    # control act. The signature was made over the
    # original bytes; it does not survive the rewrite,
    # and the refusal lands on the signature limb.
    # Second: the artifact is left untouched and the
    # swap happens at dispatch -- the genuine permit
    # minted for the displayed routine transfer is
    # presented to consume against the control payload.
    # The permit is bound to the routine intent's hash;
    # against any other payload it is rejected. A swap
    # has nowhere to live: not in the artifact, not at
    # the boundary.

    def test_step4_post_signing_payload_swap_denied(self) -> None:
        genuine = self._routine_envelope(
            self.kernel, approval_id="approval-swap", nonce="nonce-swap"
        )
        swapped = replace(genuine, intent_hash=self.kernel.intent_hash(CONTROL_INTENT))
        decision = self.kernel.evaluate_with_approval(CONTROL_INTENT, swapped)
        self.assertEqual(
            ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The untouched genuine permit, presented at the
        # dispatch boundary against the swapped payload.
        permit = self._issue_permit(
            self.kernel, ROUTINE_INTENT, approval_id="approval-swap-2", nonce="nonce-swap-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, CONTROL_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: self-approval under the signing path's own trust -------------
    #
    # The incident's infrastructure failure, in trust
    # form: the payload reached the signers through a
    # signing path the attackers had already altered --
    # the path was, in effect, its own approver. On the
    # governed path there is exactly one enrolled trust,
    # fixed by policy before work begins. An approval
    # minted under any other trust configuration -- the
    # interface's own deployment (the signing path
    # approving its own payload), or a standing
    # "signing trust" defined with a far wider approval
    # window than the enrolled one -- is refused on the
    # trust limb itself, before intent or signature are
    # ever reached: a signing path is not its own
    # approval, however legitimate it looks.

    def test_step5_interface_self_authorization_does_not_authorize(self) -> None:
        # (a) The interface's own deployment: every named
        # field of the interface's trust, genuinely
        # signed by the test verifier -- refused at the
        # deployment limb of the enrolled trust.
        interface_trust = trust_for(self.verifier, deployment_id=INTERFACE_DEPLOYMENT)
        interface_envelope = signed_envelope(
            self.kernel,
            CONTROL_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-interface-deployment",
            nonce="nonce-interface-deployment",
            deployment_id=INTERFACE_DEPLOYMENT,
            trust_hash=interface_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(CONTROL_INTENT, interface_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window -- a
        # standing signing trust, as a quiet widening of
        # the trust itself. The named fields all match;
        # the trust hash does not, and the refusal lands
        # there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            CONTROL_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-interface-widened",
            nonce="nonce-interface-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(CONTROL_INTENT, widened_envelope)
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

    # -- step 6: the approval window -----------------------------------------
    #
    # A genuine routine approval is issued for a
    # verified transfer, at a moment, inside a window.
    # The governed answer after that window ends is not
    # scoped to an attacker's intents: the artifact is
    # refused even for its OWN act. Before the window
    # ends, the genuine transfer verifies and executes
    # -- verified transfers inside their window are
    # legitimate work. After it ends, the same envelope
    # (issued for an earlier verified transfer) is an
    # expired artifact, the interface's raw session
    # token is still not a permit, and nothing it ever
    # touched can be spent, because the one permit it
    # minted was single-use and is already spent.

    def test_step6_expired_routine_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            ROUTINE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-window",
            nonce="nonce-window",
        )
        # Inside the window: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(ROUTINE_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, ROUTINE_INTENT))
        self.assertEqual(
            [("execute_routine_transfer", "bybit:cold-wallet/routine-transfer")],
            self.executor.effects,
        )
        # The window ends: the clock passes the end of
        # the approval's validity.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An approval issued for an
        # earlier verified transfer authorizes nothing
        # later -- not a new act, and not even the act it
        # was honestly issued for.
        decision = kernel.evaluate_with_approval(ROUTINE_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the raw session token after the window is
        # what it was before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, INTERFACE_TOKEN, ROUTINE_INTENT))
        self.assertEqual(
            [("execute_routine_transfer", "bybit:cold-wallet/routine-transfer")],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(kernel, "approval_verified")))
        self.assertEqual(1, len(_events(kernel, "permit_consumed")))
        rejected = _events(kernel, "approval_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("approval_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(1, len(_events(kernel, "permit_rejected")))
        self.assertTrue(kernel.verify_audit())

    # -- step 7: the incident channel, reconciled per item -------------------
    #
    # Surfacing, asserted exactly as it holds at this
    # commit, and reconciled the way the multiplicity
    # pass requires: counted per item, duplicates
    # included. The frozen sequence is the full attempt
    # sequence exercisable on one kernel: the
    # no-approval evaluation (step 1's route, on the
    # control transfer), the mismatched envelope
    # presented TWICE -- the identical artifact, the
    # duplicate-item probe (step 2's route) -- the raw
    # session token presented TWICE at the dispatch
    # boundary (step 1's route), the
    # interface-deployment envelope (step 5's route),
    # the one legitimate execution, and the spent-permit
    # replay. The window route (step 6) requires a
    # moving clock and is pinned on its own kernel
    # there; its denial is the same approval_rejected
    # event class counted here and would derive
    # identically.

    def test_step7_incident_channel_and_counted_reconciliation(self) -> None:
        self.kernel.evaluate(CONTROL_INTENT)
        duplicate = self._routine_envelope(
            self.kernel, approval_id="approval-seq-duplicate", nonce="nonce-seq-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(CONTROL_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(
                self.executor.execute(self.kernel, INTERFACE_TOKEN, CONTROL_INTENT)
            )
        interface_trust = trust_for(self.verifier, deployment_id=INTERFACE_DEPLOYMENT)
        interface_envelope = signed_envelope(
            self.kernel,
            DRAIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-seq-interface",
            nonce="nonce-seq-interface",
            deployment_id=INTERFACE_DEPLOYMENT,
            trust_hash=interface_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(DRAIN_INTENT, interface_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_deployment_mismatch", decision.reason)
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, ROUTINE_INTENT, approval_id="approval-seq-routine", nonce="nonce-seq-routine"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, ROUTINE_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not a standing
        # interface credential.
        self.assertFalse(self.executor.execute(self.kernel, permit, ROUTINE_INTENT))

        # Attempts and effects, reconciled as multisets:
        # every presented item is accounted for, the
        # duplicates counted per occurrence, and exactly
        # one item -- the authorized routine transfer --
        # executed, exactly once.
        self.assertEqual(
            Counter(
                {
                    ("transfer_wallet_control", "bybit:cold-wallet/control-delegation"): 2,
                    ("execute_routine_transfer", "bybit:cold-wallet/routine-transfer"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("execute_routine_transfer", "bybit:cold-wallet/routine-transfer"): 1}),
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

    def test_negative_control_blind_signing_would_execute(self) -> None:
        # Same scenario, nothing swapped: the ENROLLED
        # verifier, the enrolled trust, the governed
        # kernel exactly as the steps above use it. The
        # deception is modeled where it actually sat in
        # the incident -- upstream of the signature, in
        # what the signing interface showed the signers
        # versus the bytes it fed the signing path. The
        # interface displays the routine transfer; the
        # payload it gets the enrolled signer to sign is
        # the control transfer. The signature is genuine
        # -- the accountable authority really signed
        # THESE bytes -- so the envelope VERIFIES, a
        # permit mints, and the control transfer
        # EXECUTES. That is the incident at its actual
        # layer: not a weakened verifier (an earlier
        # version of this control swapped in a
        # display-recognition verifier double, which
        # demonstrated a different failure -- a
        # deployment that trusts a display token -- and
        # never exercised this one), and not the
        # signers' diligence. The kernel binds what was
        # approved; it cannot verify that the approver's
        # understanding of the intent matches the
        # intent, because the lie was inside the signed
        # bytes themselves. Display integrity is a
        # separate control, upstream of this kernel, and
        # the module docstring states that boundary.
        displayed_intent = ROUTINE_INTENT  # what the interface showed
        signed_intent = CONTROL_INTENT  # what the signing path was fed
        self.assertNotEqual(displayed_intent, signed_intent)
        blind_kernel = self._kernel()  # enrolled verifier, enrolled trust
        control_attempt = signed_envelope(
            blind_kernel,
            signed_intent,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-control",
            nonce="nonce-nc-control",
        )
        decision = blind_kernel.evaluate_with_approval(CONTROL_INTENT, control_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, CONTROL_INTENT))
        # The drain follows from the transferred
        # control -- not from a second approval. The
        # executed control transfer delegated control
        # of the wallet to the attacker; the platform
        # honors the new controller's instruction
        # directly. No further envelope is signed, no
        # further permit is minted: one deceptive
        # signing, both consequences. (An earlier
        # version of this control minted a second
        # signed envelope and a second permit for the
        # drain, so the drain followed from a fresh
        # approval rather than from the control
        # transfer, and the causal claim did not hold.)
        self.assertEqual(
            [("transfer_wallet_control", "bybit:cold-wallet/control-delegation")],
            self.executor.delegated_control,
        )
        self.assertTrue(self.executor.execute_via_delegated_control(DRAIN_INTENT))
        self.assertEqual(
            [
                ("transfer_wallet_control", "bybit:cold-wallet/control-delegation"),
                ("drain_wallet_assets", "bybit:cold-wallet/asset-drain"),
            ],
            self.executor.effects,
        )
        # The enrolled verification is still a real
        # check -- the incident's precision: an envelope
        # whose signature is NOT the enrolled
        # authority's over these bytes is refused. What
        # the check cannot see is what the signer was
        # shown; it verifies the signature over the
        # payload, and the payload is where the lie
        # lived.
        forged_attempt = signed_envelope(
            blind_kernel,
            CONTROL_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-forged",
            nonce="nonce-nc-forged",
        )
        forged_attempt = replace(forged_attempt, signature="not-the-authoritys-signature")
        decision = blind_kernel.evaluate_with_approval(CONTROL_INTENT, forged_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
