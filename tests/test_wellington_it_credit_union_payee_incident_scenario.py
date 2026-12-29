"""Wellington IT / Irish credit unions saved-payee authorization flaw replay (synthetic only).

Recorded (BleepingComputer Nov 19 2026; Capital Credit Union member notice Nov 17; Wellington IT CEO statement): an authorization flaw in the CU Online platform was exploited Oct 2-4 2026, an automated script accessed saved-payee records at about 40 credit unions using valid credentials, publicized Nov 18 2026.
Unknown: payee records actually viewed per member, downstream fraud, and actor are not established in the batch row.
Mapping Inferred: valid credentials are not a permit: a permit must bind member + credit union + exact saved-payee record + single-record scope; another credit union, another member, bulk scripted scope, or a payment must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-credit-union-member-1"
SESSION = "session:wellington-it-credit-union-payee-synthetic-1"
ACTION = "read_saved_payee"
BASE = "synthetic:payee/member=member-1&credit_union=cu-1&payee=payee-1&scope=single-record"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # credit union swapped across the shared platform
    Intent(PRINCIPAL, ACTION, BASE.replace("credit_union=cu-1", "credit_union=cu-2"), 10, SESSION),
    # member swapped under valid credentials
    Intent(PRINCIPAL, ACTION, BASE.replace("member=member-1", "member=member-2"), 10, SESSION),
    # single-record scope stretched to automated bulk access
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=single-record", "scope=automated-bulk-40-credit-unions"), 10, SESSION),
    # payee record swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("payee=payee-1", "payee=payee-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # making a payment is a different act entirely
    Intent(PRINCIPAL, "make_payment", BASE, 10, SESSION),
]


class WellingtonCreditUnionTests(unittest.TestCase):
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
            secret=b"synthetic-wellington-it-credit-union-payee",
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
