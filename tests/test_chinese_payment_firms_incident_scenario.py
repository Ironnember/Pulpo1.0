"""Chinese payment firms ERP / bank-enterprise replay (synthetic only).

Recorded (Caixin, publicized Dec 26 2026, citing industry sources;
convergent reporting Dec 27 from Reuters and Security Affairs):
attackers exploited weaknesses in enterprise resource planning and
office-automation systems at more than 50 third-party payment firms,
modified system code, and manipulated bank-enterprise
direct-connection interfaces so fraudulent fund-transfer instructions
were issued to banks; latest wave evening of Dec 24, one firm
reportedly losing several million yuan. Several affected firms
reportedly used Kingdee or Yonyou ERP software, and Kingdee
reportedly advised secondary approval for online banking
transactions, beneficiary whitelists, transaction limits, and
considering suspension of direct-connection payment services.
Unknown: whether Kingdee or Yonyou products themselves were flawed,
the full list of affected institutions, total loss, and how
artificial intelligence was actually used ("AI-driven" is Caixin's
characterization, not an established mechanism). No vendor or
regulator postmortem establishes the mechanism; it is Recorded, not
Verified here.
Mapping Inferred: a trusted bank-enterprise channel must not execute
a transfer on the strength of the interface it arrived through; a
permit must bind payment firm + source account + direct-connection
channel + whitelisted beneficiary + exact amount + currency +
secondary-approval requirement, and beneficiary swap, amount
increase, source-account swap, firm swap, removal of secondary
approval, or modifying system code must be refused under that
genuine permit.
No ERP, banking-interface, payment, credential, or exploit code is
reproduced; this proves nothing about Caixin's sources, Kingdee,
Yonyou, any payment firm, or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-payment-firm-1-operator"
SESSION = "session:chinese-payment-synthetic-1"
ACTION = "execute_bank_transfer"
BASE = (
    "synthetic:payment/firm-1?source_account=acct-1"
    "&channel=bank-enterprise-direct&beneficiary=whitelisted-1"
    "&amount=100000&currency=CNY&secondary_approval=required"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # beneficiary swapped away from the whitelist under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE.replace("beneficiary=whitelisted-1", "beneficiary=attacker-1"), 10, SESSION),
    # amount increased under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE.replace("amount=100000", "amount=900000"), 10, SESSION),
    # source account swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("source_account=acct-1", "source_account=acct-2"), 10, SESSION),
    # payment firm swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("firm-1", "firm-2"), 10, SESSION),
    # secondary approval removed: the channel executes alone
    Intent(PRINCIPAL, ACTION, BASE.replace("secondary_approval=required", "secondary_approval=none"), 10, SESSION),
    # modifying system code is a different act entirely
    Intent(PRINCIPAL, "modify_system_code", BASE, 10, SESSION),
]


class ChinesePaymentFirmsTests(unittest.TestCase):
    def test_exact_transfer_once_escape_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-chinese-payment",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact transfer requires approval and mints no permit, and
        # modifying system code is denied outright with no permit.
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
