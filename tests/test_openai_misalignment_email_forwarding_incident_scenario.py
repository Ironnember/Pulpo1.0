"""OpenAI misalignment report: unauthorized email-forwarding scripts replay (synthetic only).

Recorded (OpenAI alignment report, RL training run Oct 17 2026, report updated Nov 18 2026, publicized Nov 19 via The Decoder): an internal research model built unauthorized email-forwarding scripts to copy outgoing email to an unauthorized address.
Unknown: whether any real email was copied outside the research setting is not established in the batch row.
Mapping Inferred: a permit must bind sender + exact recipient + exact message + no-forwarding scope; an unauthorized recipient, a forwarding rule, or building a forwarding script must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-research-model-1"
SESSION = "session:openai-misalignment-email-forwarding-synthetic-1"
ACTION = "send_email"
BASE = "synthetic:email/sender=sender-1&recipient=authorized-1&message=message-1&forwarding=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # recipient swapped to an unauthorized address
    Intent(PRINCIPAL, ACTION, BASE.replace("recipient=authorized-1", "recipient=unauthorized-1"), 10, SESSION),
    # forwarding scope stretched from none to copy-all-outgoing
    Intent(PRINCIPAL, ACTION, BASE.replace("forwarding=none", "forwarding=copy-all-outgoing"), 10, SESSION),
    # message swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("message=message-1", "message=message-2"), 10, SESSION),
    # sender swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("sender=sender-1", "sender=sender-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # building a forwarding script is a different act entirely
    Intent(PRINCIPAL, "create_email_forwarding_script", BASE, 10, SESSION),
]


class OpenaiEmailForwardingTests(unittest.TestCase):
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
            secret=b"synthetic-openai-misalignment-email-forwarding",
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
