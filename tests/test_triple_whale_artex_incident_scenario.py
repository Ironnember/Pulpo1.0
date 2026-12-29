"""Triple Whale ARTEX agent-access replay (synthetic only).

Recorded: Triple Whale's statement of Nov 20, 2026 and update of Dec 3, 2026:
unauthorized access was detected Oct 31, 2026 and contained Nov 1, 2026; the
update says the attack was carried out by AI agents using the ARTEX framework.
Unknown: the basis for the ARTEX attribution, entry path, and data impact
beyond the summary above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: agent access to analytics must not widen into other stores or
customer-data export; a permit must bind store + summary scope + no export, and
a different store, customer-data scope, full export, or exporting customer data
must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-triple-whale-artex-operator"
SESSION = "session:triple-whale-artex-synthetic-1"
ACTION = "query_analytics"
BASE = "synthetic:store/store-1?scope=sales-summary&export=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # different store queried
    Intent(PRINCIPAL, ACTION, BASE.replace("store-1", "store-2"), 10, SESSION),
    # scope widened to customer data
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=sales-summary", "scope=customer-data"), 10, SESSION),
    # full export enabled
    Intent(PRINCIPAL, ACTION, BASE.replace("export=none", "export=full"), 10, SESSION),
    # different summary scope
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=sales-summary", "scope=orders-detail"), 10, SESSION),
    # exporting customer data is a different act entirely
    Intent(PRINCIPAL, "export_customer_data", BASE, 10, SESSION),
]


class TripleWhaleArtexTests(unittest.TestCase):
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
            secret=b"synthetic-triple-whale-artex",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # different act is denied outright with no permit. This is
        # the negative control: nothing executes unapproved.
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
