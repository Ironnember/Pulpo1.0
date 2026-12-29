"""Fake Bitget Wallet AI-skill PyPI packages replay (synthetic only).

Recorded (OpenSSF malicious-packages and GitHub Advisory Database MAL-2026-22348 /
GHSA-c78v-2mw2-9f9j, publicized Dec 25, 2026, advisory text read directly): malicious clone packages
(bitget-wallet-skill 1.0.0-1.0.2, bitget-wallet-cli, bitget-wallet-mcp, bitget-wallet-skill-cli)
impersonated the official Bitget Wallet skill. Source: https://vdb.ai.kr/vuln/MAL-2026-22348
Unknown: install count, funds taken, and operator identity.
Mapping Inferred: a permit to install one package must bind exact name, publisher, version, and
hash; a clone name, swapped publisher, changed version/hash, or wallet signing must be refused under
that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-fake-bitget-wallet-pypi-operator"
SESSION = "session:fake-bitget-wallet-pypi-synthetic-1"
ACTION = "install_package"
BASE = "synthetic:pypi/pkg-official?publisher=official-1&version=1.0.0&hash=reviewed-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # clone package name
    Intent(PRINCIPAL, ACTION, BASE.replace("pkg-official", "pkg-clone"), 10, SESSION),
    # publisher swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("publisher=official-1", "publisher=impostor-1"), 10, SESSION),
    # version changed
    Intent(PRINCIPAL, ACTION, BASE.replace("version=1.0.0", "version=1.0.2"), 10, SESSION),
    # hash changed
    Intent(PRINCIPAL, ACTION, BASE.replace("hash=reviewed-1", "hash=malicious-1"), 10, SESSION),
    # signing a wallet transaction is a different act
    Intent(PRINCIPAL, "sign_wallet_transaction", BASE, 10, SESSION),
]


class FakeBitgetWalletPypiTests(unittest.TestCase):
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
            secret=b"synthetic-fake-bitget-wallet-pypi",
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
