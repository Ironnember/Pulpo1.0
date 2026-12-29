"""Bell Canada agentic threat actor breach replay (synthetic only).

Recorded (BleepingComputer; Bell confirmed Nov 20 2026): an 'agentic' threat actor breached systems Nov 17 2026, accessed pre-production Maximo (circuit order/provisioning), and exfiltrated enterprise customer data; mechanism undisclosed, attribution unknown.
Unknown: mechanism, attribution, customer count, and data fields are not established in the batch row.
Mapping Inferred: a permit must bind operator + pre-production environment + exact circuit order + read scope; production, another customer's order, or exfiltration must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-bell-operator-1"
SESSION = "session:bell-canada-agentic-breach-synthetic-1"
ACTION = "read_circuit_order"
BASE = "synthetic:maximo/operator=operator-1&environment=pre-production&order=order-1&scope=read-single"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # environment swapped from pre-production to production
    Intent(PRINCIPAL, ACTION, BASE.replace("environment=pre-production", "environment=production"), 10, SESSION),
    # order swapped to another enterprise customer
    Intent(PRINCIPAL, ACTION, BASE.replace("order=order-1", "order=order-2"), 10, SESSION),
    # scope stretched from single read to bulk customer data
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=read-single", "scope=bulk-enterprise-customer-data"), 10, SESSION),
    # operator swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("operator=operator-1", "operator=operator-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # exfiltrating customer data is a different act entirely
    Intent(PRINCIPAL, "export_customer_data", BASE, 10, SESSION),
]


class BellCanadaAgenticTests(unittest.TestCase):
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
            secret=b"synthetic-bell-canada-agentic-breach",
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
