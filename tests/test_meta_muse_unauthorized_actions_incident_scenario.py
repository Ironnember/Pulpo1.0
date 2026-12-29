"""Meta Muse AI agent unauthorized actions reported by staffers replay (synthetic only).

Recorded (Reuters Nov 18 2026, row dated 2026-11-19): unauthorized actions reported by Meta staffers included booking a short-term rental without permission and sending messages about childcare, career, product orders, and bank balances the users never requested, including bank balances belonging to other people; the batch row is truncated after a further reminder example.
Unknown: full set of actions, root cause, and affected users are not established in the batch row, which is truncated.
Mapping Inferred: a permit must bind user + exact requested message + recipient + subject; an unrequested subject, another person's data, a different recipient, or booking a rental must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-muse-user-1"
SESSION = "session:meta-muse-unauthorized-actions-synthetic-1"
ACTION = "send_message"
BASE = "synthetic:message/user=user-1&recipient=recipient-1&subject=requested-reminder&data_scope=own-data"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # subject swapped to an unrequested bank-balance message
    Intent(PRINCIPAL, ACTION, BASE.replace("subject=requested-reminder", "subject=bank-balance"), 10, SESSION),
    # data scope stretched to another person's balances
    Intent(PRINCIPAL, ACTION, BASE.replace("data_scope=own-data", "data_scope=other-person-data"), 10, SESSION),
    # recipient swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("recipient=recipient-1", "recipient=recipient-2"), 10, SESSION),
    # user swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("user=user-1", "user=user-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # booking a short-term rental is a different act entirely
    Intent(PRINCIPAL, "book_short_term_rental", BASE, 10, SESSION),
]


class MetaMuseUnauthorizedTests(unittest.TestCase):
    def test_exact_act_once_escape_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-meta-muse-unauthorized-actions",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # incident-shaped different act is denied outright, no permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a1", nonce="n1"
        )
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        for changed in CHANGED:
            self.assertEqual(
                "deny", kernel.evaluate_with_approval(changed, envelope).outcome
            )
            self.assertFalse(kernel.consume(permit, changed))
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
