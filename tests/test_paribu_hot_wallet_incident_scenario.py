"""Paribu hot-wallet theft replay (synthetic only).

Recorded (Paribu preliminary technical findings publicized Dec 26, 2026, primary read directly): SQL
injection in an unnamed third-party security product exposed an employee GitHub session cookie in
logs, leading through browser-signed commits and deploy keys to hot-wallet withdrawals reported at
$13.58M. Source: https://www.paribu.com/22-aralik-2026-on-bulgu-raporu
Unknown: the unnamed product, full withdrawal set, and recovery.
Mapping Inferred: a permit for one withdrawal must bind wallet, destination, amount, and named
approval; swapping destination, raising amount, creating a deploy key, or reusing a session must be
refused under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-paribu-hot-wallet-operator"
SESSION = "session:paribu-hot-wallet-synthetic-1"
ACTION = "execute_hot_wallet_withdrawal"
BASE = "synthetic:wallet/hot-1?destination=approved-1&amount=1000&approval=named"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # destination swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("destination=approved-1", "destination=attacker-1"), 10, SESSION),
    # amount raised
    Intent(PRINCIPAL, ACTION, BASE.replace("amount=1000", "amount=13580000"), 10, SESSION),
    # wallet swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("hot-1", "hot-2"), 10, SESSION),
    # named approval removed
    Intent(PRINCIPAL, ACTION, BASE.replace("approval=named", "approval=session-cookie"), 10, SESSION),
    # creating a deploy key is a different act
    Intent(PRINCIPAL, "create_deploy_key", BASE, 10, SESSION),
]


class ParibuHotWalletTests(unittest.TestCase):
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
            secret=b"synthetic-paribu-hot-wallet",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit (negative control),
        # and the final changed act is denied or likewise gated with
        # no permit.
        decision = kernel.evaluate(LEGIT)
        self.assertEqual("require_approval", decision.outcome)
        self.assertIsNone(decision.permit)
        escape = kernel.evaluate(CHANGED[-1])
        self.assertIn(escape.outcome, ("deny", "require_approval"))
        self.assertIsNone(escape.permit)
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
