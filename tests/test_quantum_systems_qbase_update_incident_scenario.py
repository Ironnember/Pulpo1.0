"""Quantum Systems QBase malicious update from vendor server replay (synthetic only).

Recorded (Security Affairs; company confirmed an active attack by 'hostile actors' Nov 12 2026; Der Spiegel / Financial Times internal sources): a malicious QBase update was distributed from the vendor's own update server in late Oct 2026 and the unscheduled malicious update reportedly reached Bundeswehr and other customer servers; the batch row is truncated after that point.
Unknown: update contents, full customer reach, and operational effect are not established in the batch row, which is truncated.
Mapping Inferred: a permit must bind product + scheduled version + artifact digest + customer server; an unscheduled version, swapped digest, or another customer's server must be refused under that genuine permit even from the vendor's own channel.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-qbase-operator-1"
SESSION = "session:quantum-systems-qbase-update-synthetic-1"
ACTION = "install_software_update"
BASE = "synthetic:update/product=qbase&version=scheduled-1&artifact_digest=digest-1&server=customer-server-1&schedule=scheduled"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # scheduled update stretched to an unscheduled update
    Intent(PRINCIPAL, ACTION, BASE.replace("schedule=scheduled", "schedule=unscheduled"), 10, SESSION),
    # artifact digest swapped on the vendor channel
    Intent(PRINCIPAL, ACTION, BASE.replace("artifact_digest=digest-1", "artifact_digest=digest-2"), 10, SESSION),
    # version swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("version=scheduled-1", "version=malicious-1"), 10, SESSION),
    # server swapped to another customer
    Intent(PRINCIPAL, ACTION, BASE.replace("server=customer-server-1", "server=customer-server-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # grounding the fleet is a different act entirely
    Intent(PRINCIPAL, "ground_drone_fleet", BASE, 10, SESSION),
]


class QuantumSystemsQbaseTests(unittest.TestCase):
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
            secret=b"synthetic-quantum-systems-qbase-update",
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
