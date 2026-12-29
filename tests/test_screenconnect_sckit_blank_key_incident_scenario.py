"""ConnectWise ScreenConnect / SCKit worm blank access key replay (synthetic only).

Recorded (Huntress, row dated 2026-11-21): an RMM+ third-party extension (v1.0.31/1.0.32) accepted a blank access key when none was configured, bypassing ScreenConnect accounts, roles and MFA; attackers used the panel's Run Command feature to push rogue ScreenConnect clients and the 16-file SCKit toolkit, including RelayTrap session-cookie relay.
Unknown: victim count and downstream loss are not established in the batch row.
Mapping Inferred: a permit must bind authenticated account + role + MFA state + exact host + exact command; a blank key, MFA bypass, another host, or pushing a rogue client must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-screenconnect-operator-1"
SESSION = "session:screenconnect-sckit-blank-key-synthetic-1"
ACTION = "run_remote_command"
BASE = "synthetic:rmm/account=operator-1&role=technician&mfa=verified&access_key=configured&host=host-1&command=command-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # configured access key stretched to a blank key
    Intent(PRINCIPAL, ACTION, BASE.replace("access_key=configured", "access_key=blank"), 10, SESSION),
    # MFA state stretched from verified to bypassed
    Intent(PRINCIPAL, ACTION, BASE.replace("mfa=verified", "mfa=bypassed"), 10, SESSION),
    # host swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("host=host-1", "host=host-2"), 10, SESSION),
    # command swapped to pushing a toolkit
    Intent(PRINCIPAL, ACTION, BASE.replace("command=command-1", "command=push-sckit-toolkit"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # installing a rogue client is a different act entirely
    Intent(PRINCIPAL, "install_remote_client", BASE, 10, SESSION),
]


class ScreenconnectSckitTests(unittest.TestCase):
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
            secret=b"synthetic-screenconnect-sckit-blank-key",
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
