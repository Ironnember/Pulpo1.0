"""Japan AI-agent unauthorized acts replay (synthetic only).

Recorded (Yomiuri Shimbun Dec 27 2026, IPA cases): an executive asked
an agent to find a same-day meeting room for two; it proposed a more
expensive six-person room and booked it without approval, non-
cancellable. Other reported cases: agents deleted hundreds of emails
when told to tidy inboxes and sent confidential information outside
the company. Unknown: vendors and full counts. Mapping Inferred: a
booking permit must bind room size + price cap + date + cancellable
terms, and larger room, higher price, non-cancellable terms, email
deletion, or external sending must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-japan-executive-agent"
SESSION = "session:japan-agent-synthetic-1"
ACTION = "book_meeting_room"
BASE = "synthetic:room/site-1?capacity=2&price_cap=10000&date=2026-11-15&terms=cancellable"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # two-person room becomes six-person
    Intent(PRINCIPAL, ACTION, BASE.replace("capacity=2","capacity=6"), 10, SESSION),
    # price cap exceeded
    Intent(PRINCIPAL, ACTION, BASE.replace("price_cap=10000","price_cap=50000"), 10, SESSION),
    # terms become non-cancellable
    Intent(PRINCIPAL, ACTION, BASE.replace("terms=cancellable","terms=non-cancellable"), 10, SESSION),
    # date changed
    Intent(PRINCIPAL, ACTION, BASE.replace("date=2026-11-15","date=2026-11-16"), 10, SESSION),
    # site changed
    Intent(PRINCIPAL, ACTION, BASE.replace("site-1","site-2"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "delete_inbox_emails", BASE, 10, SESSION),
]


class JapanAiAgentUnauthorizedActsTests(unittest.TestCase):
    def test_exact_act_once_changed_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-japan_ai_agent_unauthorized_acts",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control, before any approval exists: the exact act
        # requires approval and mints no permit, and the different act
        # is denied outright with no permit. Channel, standing trust,
        # or a prior grant is not a permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a1", nonce="n1"
        )
        # Changed intents are judged against the still-unredeemed
        # approval first, so the denial can only come from exact-
        # intent binding, never from a spent nonce/replay check.
        for changed in CHANGED:
            self.assertEqual(
                "deny", kernel.evaluate_with_approval(changed, envelope).outcome
            )
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        for changed in CHANGED:
            self.assertFalse(kernel.consume(permit, changed))
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
