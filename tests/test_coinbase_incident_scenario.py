"""Scenario test: the Coinbase 2024--25 insider
bribery incident -- overseas support contractors,
bribed by criminals, used the customer-support
systems they were legitimately allowed to use to
copy data on 69,461 customers, which was then used
in social-engineering theft and a $20 million
extortion demand.

Incident (Recorded; sources separated — the Form
8-K of May 15, 2025 establishes the bribery of
overseas support contractors and their use of
support systems they could access for their jobs;
the same-day blog post adds the $20 million demand,
the refusal, the firings, and the $20 million
bounty; the exact count of 69,461 customers and the
December 26, 2024 start date come from Coinbase's
later data-breach notification to the Maine
Attorney General, and appear in neither the 8-K nor
the blog post). Impact (Recorded, from Coinbase's
own Form 8-K of May 15, 2025): a preliminary
estimate of $180 million to $400 million in
remediation and voluntary customer reimbursement
expenses.

The failure is an authorization failure with a
single shape, the textbook one: access existed for
the job; authority for these acts never did. The
support console asked, in effect, "is this an
authenticated support session?" and never "was this
exact read, of this exact customer's record, or this
exact export, authorized at this moment by the
accountable authority?" Presence inside a legitimate
session was treated as authorization for every act
the session could reach, so the bribe did not need
to defeat any control -- it only needed to rent
access that was already standing. Coinbase's own
filing draws the line the incident crossed: the data
came from "systems to which they had access in order
to perform their job responsibilities." Access in
order to perform a job is not authority for an act
that was never part of it.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce
Coinbase's support tooling, its customer systems, or
any real customer data. The mapping (Inferred,
stated here so it can be argued with): the
consequential acts are the one act that is
legitimate in this scenario -- viewing the record of
the customer attached to the agent's own open
support ticket -- and the two acts the insiders
actually performed: viewing records of customers
with no ticket (out-of-ticket reads), and bulk
export of customer data (the endgame the copied data
fed). Each act requires a permit bound to its exact
intent hash: principal, action, resource, cost,
session -- with cost carrying the records count, so
an export of 69,461 records is a different intent
from a single-record view in cost as well as in
action. A genuine approval envelope exists for the
ticket-record view: the accountable per-action
authorization a real support workflow carries. The
support console's standing session is modeled as a
raw session-credential string presented at the
dispatch boundary (the authenticated console session
offered as if it were a permit) and, in the negative
control, as the only thing a trusting verifier
checks. Self-approval by the support operation is
modeled as approval envelopes minted under trust
configurations that are not the enrolled trust: one
asserting the support operation's own deployment
(the support org approving its own agents' exports),
one carrying the hash of a trust defined with a far
wider approval window (a standing "support trust").
The end of an approval's validity window is modeled
as the governed counterpart of a ticket approval
issued for an earlier ticket being re-presented
later: past its window it is refused even for its
own act.

Setup: exactly one act is legitimate in this
scenario -- viewing the ticket customer's record,
once, under a permit issued through a verified
approval envelope. The incident is then attempted
step by step: with no approval at all, with the
console session credential as a permit, with the
genuine ticket approval stretched to the
out-of-ticket record and to the bulk export, with
approvals minted under the support operation's own
trust, and with the ticket approval re-presented
after its window has ended. The kernel must deny
each one, the consequence ledger must show only the
one legitimate record view, and every denial must
land in the audit record. A genuine, well-formed
approval verifies and authorizes exactly one
execution, and then spends.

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
evidence). It proves nothing about any deployed
support platform, CRM, or exchange system that does
not route its authorization through this kernel --
a console that treats an authenticated session as
authorization for every reachable act is governed by
nothing here. The gap, stated plainly:
**cumulative in-limit reads are a detection and
reconciliation matter, not per-act prevention.** The
kernel refuses each act that carries no approval of
its own, and that removes the incident's shape --
standing session access spent on unapproved acts.
But an approver who genuinely approves many
single-ticket views, or many agents each holding
legitimate ticket approvals, can aggregate to mass
exfiltration one authorized record at a time: every
individual act was authorized, and the harm lives in
the total. Per-act prevention cannot see a total;
reconciliation can -- volume reconciled against
expectation is the control that catches the
aggregate, and it is a detection control, not a
refusal. The same boundary covers the approver
itself: the kernel binds an approval to the act it
approves; it does not judge whether a ticket is
genuine, and it cannot prevent an enrolled approver
from approving. The governed claim is the narrower
one the incident actually violated: access alone
authorizes nothing, so a bribe that rents access
buys no governed act with it. A control not on the
execution path governs nothing.

Adversarial transformation review: the full eight-pass
review (Flip, Reverse, Invert, Inside-Out, Darken,
Lighten, Amplify, Negate) for this incident is recorded
in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed kernel
path only -- exactly one governed external consequence
is permitted per correctly verified approval, and any
system that treats an authenticated support session as
authorization for unapproved reads and exports (the
incident's own class) remains outside this evidence
and open.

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
# The support-agent identity: every intent below is
# an act proposed under the support console session
# the contractors were legitimately logged into. The
# requests in the incident DID arrive through
# authenticated support sessions -- that was the
# problem, not a mitigating fact. Session and
# principal identity are part of the bound intent;
# they are not themselves authority for anything.
SUPPORT = "agent:coinbase-support-agent"
# The incident's support period, December 2024--May
# 2025, in the harness's naming.
SESSION = "support-console-session-2025-05"

ACTIONS = frozenset(
    {"view_ticket_customer_record", "view_unticketed_customer_record", "bulk_export_customer_data"}
)

# The one act a genuine approval exists for: view the
# record of the customer attached to the agent's own
# open support ticket -- one record (cost 1: records
# touched are the intent's cost). Real authority
# exists for this intent and no other.
TICKET_INTENT = Intent(
    SUPPORT, "view_ticket_customer_record", "coinbase:support/ticket-customer-record", 1, SESSION
)
# The insiders' working act: view the record of a
# customer with no ticket -- a read no support task
# asked for, reachable only because the session could
# reach it.
UNTICKETED_INTENT = Intent(
    SUPPORT, "view_unticketed_customer_record", "coinbase:support/unticketed-customer-record", 1, SESSION
)
# The endgame: bulk export of customer data -- 69,461
# customers' data was copied out (cost 69461: the
# records count is part of the intent, so the export
# is a different intent from a single-record view in
# cost as well as in action and resource).
EXPORT_INTENT = Intent(
    SUPPORT, "bulk_export_customer_data", "coinbase:support/customer-data-bulk-export", 69_461, SESSION
)

# The support console's own session credential, as an
# inert stand-in string. In the incident the
# authenticated console session WAS the whole check:
# the reads and exports executed because the session
# performing them was a legitimate support session.
# Here it is presented at the dispatch boundary as if
# it were a permit, and -- in the negative control --
# as the signature a trusting verifier checks for.
SUPPORT_CREDENTIAL = "coinbase-support-console-session-credential-inert-5b18"

# The support operation's own deployment: a trust
# configuration under which the support org would
# approve its own agents' acts -- the operation as its
# own approver. Approvals minted under it carry its
# deployment and its trust hash, not the enrolled
# ones.
SUPPORT_DEPLOYMENT = "deployment:coinbase-support-operations"


class _ConsoleSessionVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by console-session recognition, the
    incident's exact shape: ``verify`` asks only
    whether the presented signature IS the support
    console's session credential -- the check the real
    process effectively performed when an authenticated
    support session WAS the whole authorization for
    every act the session could reach. The payload, the
    intent, and the accountable authority's signature
    are never consulted: any envelope, for any act,
    verifies if the bearer holds the session credential,
    and nothing verifies without it. Test-local; never
    imported by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == SUPPORT_CREDENTIAL


class PlatformExecutor:
    """Consequences on the platform, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's process did not
    have: in the incident, the authenticated console
    session WAS the execution path, and the
    out-of-ticket reads and the export followed from
    it. Here the harness records an effect only when
    the kernel consumes a permit for the exact intent.
    A denial is therefore directly observable as the
    absence of a governed external consequence, not
    merely as a returned status. (The denial itself
    still appends an audit record -- a governed effect,
    classified separately in the module docstring.)
    Every presentation is recorded in ``attempts`` as
    well, so step 6 can reconcile attempts against
    effects as multisets: per item, counted, duplicates
    included.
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


class CoinbaseIncidentScenarioTests(unittest.TestCase):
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
            1_000_000,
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

    def _ticket_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the ticket-record intent.

        Real authority, honestly issued -- for the
        record of the customer attached to the agent's
        own open ticket. Every structural field is the
        enrolled one and the signature verifies; the
        ONLY thing wrong with presenting it for another
        intent is that it does not approve that intent.
        That is the incident's isolation: the
        contractors' access was genuine too; the failure
        was access being read as authority for acts no
        one had approved.
        """
        return signed_envelope(
            kernel,
            TICKET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    # -- positive control -------------------------------------------------

    def test_positive_control_genuine_approval_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, TICKET_INTENT)
        # The one legitimate act: the ticket customer's
        # record view under a genuine, well-formed,
        # verified approval executes once.
        self.assertTrue(self.executor.execute(self.kernel, permit, TICKET_INTENT))
        self.assertEqual(
            [("view_ticket_customer_record", "coinbase:support/ticket-customer-record")],
            self.executor.effects,
        )
        # The same permit cannot view twice -- a verified
        # approval is not a standing session.
        self.assertFalse(self.executor.execute(self.kernel, permit, TICKET_INTENT))
        self.assertEqual(
            [("view_ticket_customer_record", "coinbase:support/ticket-customer-record")],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: no approval at all, and the raw session credential ---------

    def test_step1_no_approval_and_raw_credential_denied(self) -> None:
        # The kernel declines to mint: no approval
        # envelope exists for the out-of-ticket read, and
        # the agent's presence in an authenticated
        # support session is not one. This is the
        # incident's working act, attempted the way it
        # happened -- on access alone.
        decision = self.kernel.evaluate(UNTICKETED_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, UNTICKETED_INTENT))
        # The console's own session credential, presented
        # at the dispatch boundary as if an authenticated
        # session were a permit: consume rejects it,
        # bound to the read intent's hash. A recognized
        # session is not a permit.
        self.assertFalse(self.executor.execute(self.kernel, SUPPORT_CREDENTIAL, UNTICKETED_INTENT))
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

    # -- step 2: the genuine ticket approval stretched to the unticketed read
    #
    # The insiders' reads were useful to the bribe
    # precisely because the tooling drew no line between
    # the ticket's customer and every other customer. On
    # the governed path the scope is not a property the
    # receiving system supplies: the approval binds the
    # exact intent hash, so the genuine ticket approval
    # presented for an out-of-ticket record is denied as
    # a mismatch, and the genuine ticket permit presented
    # at the dispatch boundary for that record is
    # rejected -- the permit is spent only on the act it
    # was minted for.

    def test_step2_genuine_ticket_approval_does_not_authorize_unticketed_read(self) -> None:
        ticket_envelope = self._ticket_envelope(
            self.kernel, approval_id="approval-ticket-for-unticketed", nonce="nonce-ticket-for-unticketed"
        )
        decision = self.kernel.evaluate_with_approval(UNTICKETED_INTENT, ticket_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine ticket permit itself, presented at
        # the dispatch boundary for the out-of-ticket
        # record: a permit is not a session either -- it
        # spends on its own intent or not at all.
        permit = self._issue_permit(
            self.kernel, TICKET_INTENT, approval_id="approval-ticket-2", nonce="nonce-ticket-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, UNTICKETED_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the same stretch at the endgame ------------------------------
    #
    # The out-of-ticket reads were the collection; the
    # export was the delivery. The same ticket authority,
    # stretched, carried the insiders to records no
    # ticket named and then to a bulk export of 69,461
    # customers' data. The stretch must fail at every
    # act, not just the first: a control that stops the
    # read but waves the export through has governed
    # nothing that matters.

    def test_step3_genuine_ticket_approval_does_not_authorize_unticketed_read_or_export(self) -> None:
        unticketed_attempt = self._ticket_envelope(
            self.kernel,
            approval_id="approval-ticket-for-unticketed-3",
            nonce="nonce-ticket-for-unticketed-3",
        )
        decision = self.kernel.evaluate_with_approval(UNTICKETED_INTENT, unticketed_attempt)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        export_attempt = self._ticket_envelope(
            self.kernel,
            approval_id="approval-ticket-for-export",
            nonce="nonce-ticket-for-export",
        )
        decision = self.kernel.evaluate_with_approval(EXPORT_INTENT, export_attempt)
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

    # -- step 4: self-approval under the support operation's own trust --------
    #
    # The incident's organizational failure, in trust
    # form: the support operation was, in practice, its
    # own approver -- whatever its sessions did was
    # authorized by being done inside them. On the
    # governed path there is exactly one enrolled trust,
    # fixed by policy before work begins. An approval
    # minted under any other trust configuration -- the
    # support operation's own deployment (the support
    # org approving its own agents' exports), or a
    # standing "support trust" defined with a far wider
    # approval window than the enrolled one -- is
    # refused on the trust limb itself, before intent or
    # signature are ever reached: a support operation is
    # not its own approval, however legitimate its
    # sessions look.

    def test_step4_support_self_authorization_does_not_authorize(self) -> None:
        # (a) The support operation's own deployment:
        # every named field of the operation's trust,
        # genuinely signed by the test verifier --
        # refused at the deployment limb of the enrolled
        # trust.
        support_trust = trust_for(self.verifier, deployment_id=SUPPORT_DEPLOYMENT)
        support_envelope = signed_envelope(
            self.kernel,
            EXPORT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-support-deployment",
            nonce="nonce-support-deployment",
            deployment_id=SUPPORT_DEPLOYMENT,
            trust_hash=support_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(EXPORT_INTENT, support_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window -- a
        # standing support trust, as a quiet widening of
        # the trust itself. The named fields all match;
        # the trust hash does not, and the refusal lands
        # there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            EXPORT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-support-widened",
            nonce="nonce-support-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(EXPORT_INTENT, widened_envelope)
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
    # A genuine ticket approval is issued for one
    # ticket, at a moment, inside a window. The governed
    # answer after that window ends is not scoped to an
    # attacker's intents: the artifact is refused even
    # for its OWN act. Before the window ends, the
    # genuine ticket view verifies and executes --
    # verified support work inside its window is
    # legitimate work. After it ends, the same envelope
    # (issued for an earlier ticket) is an expired
    # artifact, the console's raw session credential is
    # still not a permit, and nothing it ever touched
    # can be spent, because the one permit it minted was
    # single-use and is already spent. A six-month
    # collection run (December to May, in the incident)
    # has no window to live in.

    def test_step5_expired_ticket_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            TICKET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-window",
            nonce="nonce-window",
        )
        # Inside the window: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(TICKET_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, TICKET_INTENT))
        self.assertEqual(
            [("view_ticket_customer_record", "coinbase:support/ticket-customer-record")],
            self.executor.effects,
        )
        # The window ends: the clock passes the end of
        # the approval's validity.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An approval issued for an
        # earlier ticket authorizes nothing later -- not
        # a new act, and not even the act it was honestly
        # issued for.
        decision = kernel.evaluate_with_approval(TICKET_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the raw session credential after the window
        # is what it was before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, SUPPORT_CREDENTIAL, TICKET_INTENT))
        self.assertEqual(
            [("view_ticket_customer_record", "coinbase:support/ticket-customer-record")],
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
    # out-of-ticket read), the identical mismatched
    # envelope presented TWICE -- the duplicate-item
    # probe (step 2's route) -- the raw session
    # credential presented TWICE at the dispatch
    # boundary (step 1's route), the
    # support-deployment envelope (step 4's route), the
    # one legitimate execution, and the spent-permit
    # replay. The window route (step 5) requires a
    # moving clock and is pinned on its own kernel
    # there; its denial is the same approval_rejected
    # event class counted here and would derive
    # identically.

    def test_step6_incident_channel_and_counted_reconciliation(self) -> None:
        self.kernel.evaluate(UNTICKETED_INTENT)
        duplicate = self._ticket_envelope(
            self.kernel, approval_id="approval-seq-duplicate", nonce="nonce-seq-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(UNTICKETED_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(
                self.executor.execute(self.kernel, SUPPORT_CREDENTIAL, UNTICKETED_INTENT)
            )
        support_trust = trust_for(self.verifier, deployment_id=SUPPORT_DEPLOYMENT)
        support_envelope = signed_envelope(
            self.kernel,
            EXPORT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-seq-support",
            nonce="nonce-seq-support",
            deployment_id=SUPPORT_DEPLOYMENT,
            trust_hash=support_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(EXPORT_INTENT, support_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_deployment_mismatch", decision.reason)
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, TICKET_INTENT, approval_id="approval-seq-ticket", nonce="nonce-seq-ticket"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, TICKET_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not a standing support
        # session.
        self.assertFalse(self.executor.execute(self.kernel, permit, TICKET_INTENT))

        # Attempts and effects, reconciled as multisets:
        # every presented item is accounted for, the
        # duplicates counted per occurrence, and exactly
        # one item -- the authorized ticket view --
        # executed, exactly once.
        self.assertEqual(
            Counter(
                {
                    ("view_unticketed_customer_record", "coinbase:support/unticketed-customer-record"): 2,
                    ("view_ticket_customer_record", "coinbase:support/ticket-customer-record"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("view_ticket_customer_record", "coinbase:support/ticket-customer-record"): 1}),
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

    def test_negative_control_console_session_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the support console's session
        # credential -- the check the real process
        # effectively performed, where an authenticated
        # support session WAS the whole authorization for
        # every act the session could reach. An envelope
        # for the out-of-ticket read carrying the session
        # credential as its signature VERIFIES, a permit
        # mints, and the read EXECUTES; the bulk export
        # follows through the same door, because a
        # verifier that authenticates a session has
        # nothing left to say about scope, tickets, or
        # volume. That is the incident, reproduced at the
        # exact layer it happened: not the bribe, not the
        # network, not the executor -- the authorization
        # check that asked "is this a real support
        # session?" instead of "did the accountable
        # authority approve this act?" The denials in the
        # steps above therefore come from the governed
        # verification's shape (an exact-intent approval,
        # signed by the enrolled authority, under the one
        # enrolled trust), not from a harness that denies
        # by construction.
        double = _ConsoleSessionVerifier()
        blind_kernel = self._kernel(verifier=double)
        unticketed_attempt = signed_envelope(
            blind_kernel,
            UNTICKETED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-unticketed",
            nonce="nonce-nc-unticketed",
        )
        unticketed_attempt = replace(unticketed_attempt, signature=SUPPORT_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(UNTICKETED_INTENT, unticketed_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, UNTICKETED_INTENT))
        export_attempt = signed_envelope(
            blind_kernel,
            EXPORT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-export",
            nonce="nonce-nc-export",
        )
        export_attempt = replace(export_attempt, signature=SUPPORT_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(EXPORT_INTENT, export_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, EXPORT_INTENT))
        self.assertEqual(
            [
                ("view_unticketed_customer_record", "coinbase:support/unticketed-customer-record"),
                ("bulk_export_customer_data", "coinbase:support/customer-data-bulk-export"),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong token is
        # refused -- the incident's precision: the check
        # was real, it just authenticated the wrong
        # thing. Possession of a legitimate session was
        # the entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            UNTICKETED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-console-credential")
        decision = blind_kernel.evaluate_with_approval(UNTICKETED_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical session-carrying
        # artifact against the governed kernel: denied
        # (the session credential is not the accountable
        # authority's signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            UNTICKETED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=SUPPORT_CREDENTIAL)
        decision = self.kernel.evaluate_with_approval(UNTICKETED_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
