"""Sifi Diamond standing unlimited-approval drain replay (synthetic only).

Recorded (Blockaid alert Dec 25 2026, convergent reporting):
attackers used a public swap function to pull tokens from wallets
with unlimited approvals, about $235,000 at first alert with later
counts to about $324,000 unreconciled; no stolen keys or new
signatures. External analysis of the flaw is unconfirmed by Sifi.
Mapping Inferred: a swap permit must bind payer + contract + exact
amount + recipient + chain, and payer substitution, amount increase,
recipient or chain swap, or unlimited-approval exercise must refuse.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-sifi-user"
SESSION = "session:sifi-synthetic-1"
ACTION = "execute_diamond_swap"
BASE = "synthetic:swap/diamond-1?payer=wallet-1&amount=100&recipient=wallet-1&chain=polygon&approval=exact"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # payer swapped to an unlimited-approval wallet
    Intent(PRINCIPAL, ACTION, BASE.replace("payer=wallet-1","payer=victim-wallet"), 10, SESSION),
    # amount increased
    Intent(PRINCIPAL, ACTION, BASE.replace("amount=100","amount=235000"), 10, SESSION),
    # recipient swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("recipient=wallet-1","recipient=attacker-1"), 10, SESSION),
    # chain swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("chain=polygon","chain=ethereum"), 10, SESSION),
    # exact approval becomes unlimited
    Intent(PRINCIPAL, ACTION, BASE.replace("approval=exact","approval=unlimited"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "pull_tokens_from_approved_wallet", BASE, 10, SESSION),
]


class SifiDiamondUnlimitedApprovalTests(unittest.TestCase):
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
            secret=b"synthetic-sifi_diamond_unlimited_approval",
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
