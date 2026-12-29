"""Heleket invoice lure / unbound USDT approval replay (synthetic only).

Recorded (Corgea primary analysis Dec 27 2026): 24 PyPI/npm packages
and 11 MCP servers advertised a fake legacy Heleket invoice gateway;
invoice links encoded only amount and four-hour expiry, with no
merchant, payee address, or signature, so the gateway page chose
where money settled and READMEs/tool notes steered payers/agents to
sign a USDT TRC-20 approve. Unknown: confirmed victims. Mapping
Inferred: an approval must bind merchant + payee + amount + token/
network + expiry + invoice, and payee, merchant, amount, expiry,
network, or tool-directed link delivery must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-heleket-payer"
SESSION = "session:heleket-synthetic-1"
ACTION = "approve_usdt_payment"
BASE = "synthetic:invoice/merchant-1?payee=wallet-1&amount=100&token=USDT&network=TRC20&expiry=4h&invoice=inv-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # payee swapped by the gateway
    Intent(PRINCIPAL, ACTION, BASE.replace("payee=wallet-1","payee=attacker-wallet"), 10, SESSION),
    # merchant removed (unbound invoice)
    Intent(PRINCIPAL, ACTION, BASE.replace("merchant-1","merchant-none"), 10, SESSION),
    # amount increased
    Intent(PRINCIPAL, ACTION, BASE.replace("amount=100","amount=10000"), 10, SESSION),
    # expiry extended
    Intent(PRINCIPAL, ACTION, BASE.replace("expiry=4h","expiry=unlimited"), 10, SESSION),
    # network swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("network=TRC20","network=other"), 10, SESSION),
    # invoice swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("invoice=inv-1","invoice=inv-2"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "send_invoice_link_to_phone", BASE, 10, SESSION),
]


class HeleketInvoiceLureTests(unittest.TestCase):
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
            secret=b"synthetic-heleket_invoice_lure",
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
