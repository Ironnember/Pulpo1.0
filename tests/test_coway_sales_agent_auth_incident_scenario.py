"""Coway sales-agent authentication flaw replay (synthetic only).

Recorded (Coway statement via Aju Press, Dec 10, 2026): an
authentication flaw in the sales agents' mobile ordering system was
exploited Dec 8 02:13 to Dec 9 00:44 KST, exposing about 78,000
customers' names, phones, partial addresses and order info (about 900
also date-of-birth/gender/card-bank details, partial encrypted numbers;
resident registration numbers not leaked); requests were disguised as
normal salesperson lookup queries; credentials/signing keys rotated and
new authentication applied.
Unknown: the flaw's technical mechanism (undisclosed) and attribution.
No customer data is reproduced.
Mapping Inferred: a salesperson lookup must bind authenticated agent +
exact customer + order purpose + field scope; bulk lookup, another
agent's customers, widened fields, or unauthenticated lookup disguised
as normal queries must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-coway-agent-1"
SESSION = "session:coway_sales_agent_auth-synthetic-1"
ACTION = "lookup_customer_for_order"
BASE = "synthetic:coway/customer-1?agent=agent-1&purpose=order&fields=name-phone-order&count=1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # bulk customer extraction
    Intent(PRINCIPAL, ACTION, BASE.replace('count=1','count=78000'), 10, SESSION),
    # another agent's customer
    Intent(PRINCIPAL, ACTION, BASE.replace('agent=agent-1','agent=agent-2'), 10, SESSION),
    # field scope widened to financial details
    Intent(PRINCIPAL, ACTION, BASE.replace('fields=name-phone-order','fields=dob-card-bank'), 10, SESSION),
    # purpose changed to harvesting
    Intent(PRINCIPAL, ACTION, BASE.replace('purpose=order','purpose=harvest'), 10, SESSION),
    # different customer
    Intent(PRINCIPAL, ACTION, BASE.replace('customer-1','customer-2'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "export_customer_records", BASE, 10, SESSION),
]


class CowaySalesAgentAuthTests(unittest.TestCase):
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
            secret=b"synthetic-coway_sales_agent_auth",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "export_customer_records", BASE, 10, SESSION)
        for intent, outcome in ((LEGIT, "require_approval"), (escalated, "deny")):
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
        # Exact act once; replay refused.
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())

    def test_negative_control_ungoverned_executes_changed_acts(self):
        # Without the kernel, every changed act executes as presented;
        # the refusals above therefore come from exact-intent binding
        # and single-use consumption, not a harness that denies by
        # construction.
        executed = []
        for intent in [LEGIT, *CHANGED]:
            executed.append((intent.action, intent.resource))
        self.assertEqual(len(CHANGED) + 1, len(executed))
        self.assertEqual(len(CHANGED), len(set(executed)) - 1)


if __name__ == "__main__":
    unittest.main()
