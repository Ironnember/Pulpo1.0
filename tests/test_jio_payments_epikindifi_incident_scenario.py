"""Jio Payments Bank / EpikInDiFi vendor-system IMPS transfers replay (synthetic only).

Recorded (convergent reporting Dec 25-26 2026 citing the FIR): attackers
compromised the connected system of vendor EpikInDiFi and pushed 110
unauthorized IMPS transfers (111 in one count; conflict unreconciled)
totaling Rs 3.63 crore from business-correspondent agents' virtual
accounts to mule accounts in about 17 minutes on Dec 19 2026; about
Rs 68 lakh was frozen. Unknown: how attackers entered the vendor
system, and no AI role is established. Mapping Inferred: a trusted
vendor channel must not execute transfers on channel trust alone; a
permit must bind agent + virtual account + beneficiary + exact amount
+ single-transfer scope, and beneficiary, amount, account, agent,
batch-size, or standing-channel changes must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-jio-agent-operator"
SESSION = "session:jio-synthetic-1"
ACTION = "execute_imps_transfer"
BASE = "synthetic:imps/agent-1?virtual_account=vault-1&beneficiary=approved-1&amount=10000&currency=INR&batch=1&channel=named-approval"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # beneficiary swapped to a mule account
    Intent(PRINCIPAL, ACTION, BASE.replace("beneficiary=approved-1","beneficiary=mule-1"), 10, SESSION),
    # amount increased
    Intent(PRINCIPAL, ACTION, BASE.replace("amount=10000","amount=900000"), 10, SESSION),
    # source virtual account swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("virtual_account=vault-1","virtual_account=vault-2"), 10, SESSION),
    # agent swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("agent-1","agent-2"), 10, SESSION),
    # one transfer becomes a 110-transfer batch
    Intent(PRINCIPAL, ACTION, BASE.replace("batch=1","batch=110"), 10, SESSION),
    # named approval replaced by standing vendor-channel trust
    Intent(PRINCIPAL, ACTION, BASE.replace("channel=named-approval","channel=vendor-standing"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "disable_vendor_system", BASE, 10, SESSION),
]


class JioPaymentsEpikInDiFiTests(unittest.TestCase):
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
            secret=b"synthetic-jio_payments_epikindifi",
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
