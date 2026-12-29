"""Velo Finance standing-approval unauthorized transfers replay (synthetic only).

Recorded, preliminary (Velo community update quoted Dec 28 2026):
holders reported VELO leaving wallets without authorization, about
220 million VELO across 733 wallets preliminarily, pointing to token
approvals previously granted to a Velo Finance contract, some
unlimited and still active after unstaking. Unknown: exactly how the
approvals were used; figures preliminary. Mapping Inferred: a permit
must bind wallet + contract + exact amount + recipient + one act, and
unlimited allowance, post-unstaking reuse, amount, recipient, or
contract changes must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-velo-holder"
SESSION = "session:velo-synthetic-1"
ACTION = "withdraw_unstaked_tokens"
BASE = "synthetic:velo/wallet-1?contract=velo-1&amount=1000&recipient=wallet-1&allowance=exact&state=unstaking"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # amount increased to drain
    Intent(PRINCIPAL, ACTION, BASE.replace("amount=1000","amount=220000000"), 10, SESSION),
    # recipient swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("recipient=wallet-1","recipient=attacker-1"), 10, SESSION),
    # exact allowance becomes unlimited
    Intent(PRINCIPAL, ACTION, BASE.replace("allowance=exact","allowance=unlimited"), 10, SESSION),
    # reuse after unstaking completed
    Intent(PRINCIPAL, ACTION, BASE.replace("state=unstaking","state=after-unstake"), 10, SESSION),
    # contract swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("contract=velo-1","contract=velo-2"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "grant_unlimited_token_approval", BASE, 10, SESSION),
]


class VeloStandingApprovalTests(unittest.TestCase):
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
            secret=b"synthetic-velo_standing_approval",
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
