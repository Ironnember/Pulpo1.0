"""Butter Network legacy Router V3 standing-approval drain replay (synthetic only).

Recorded (Blockaid alert Dec 24 2026, convergent on-chain checks):
an attacker used retired Router V3 to pull tokens from wallets that
had approved it during earlier swaps, with no new signature; totals
near $3.2M were reported with victim-count conflicts unreconciled,
and Butter confirmed no post-mortem cause. Mapping Inferred: retiring
a contract must retire its authority; a swap permit must bind current
router + token + exact amount + recipient + chain + one use, and
legacy-router, amount, recipient, chain, or standing-reuse changes
must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-butter-user"
SESSION = "session:butter-synthetic-1"
ACTION = "execute_token_swap"
BASE = "synthetic:swap/router-current?token=TOKEN&amount=100&recipient=wallet-1&chain=ethereum&approval=single-use"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # retired Router V3 substituted
    Intent(PRINCIPAL, ACTION, BASE.replace("router-current","router-v3-retired"), 10, SESSION),
    # amount increased to drain
    Intent(PRINCIPAL, ACTION, BASE.replace("amount=100","amount=100000"), 10, SESSION),
    # recipient swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("recipient=wallet-1","recipient=attacker-1"), 10, SESSION),
    # chain swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("chain=ethereum","chain=tron"), 10, SESSION),
    # single-use becomes standing approval
    Intent(PRINCIPAL, ACTION, BASE.replace("approval=single-use","approval=standing"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "pull_tokens_without_signature", BASE, 10, SESSION),
]


class ButterRouterV3StandingApprovalTests(unittest.TestCase):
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
            secret=b"synthetic-butter_router_v3_standing_approval",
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
