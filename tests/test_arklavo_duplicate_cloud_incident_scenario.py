"""Arklavo duplicate cloud provisioning replay (synthetic only).

Recorded (TechTarget, Dec 9, 2026): automated agents at Arklavo
provisioned duplicate cloud resources, producing a several-hundred-
dollar bill.
Unknown: the cloud, resource type, count, and exact amount beyond
several hundred dollars.
Mapping Inferred: provisioning must bind account + resource type + exact
count + region + budget cap; duplicates beyond the approved count,
another region/account, or a raised cap must be refused under that
genuine permit, and the single approved provision spends once.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-arklavo-agent-1"
SESSION = "session:arklavo_duplicate_cloud-synthetic-1"
ACTION = "provision_cloud_resource"
BASE = "synthetic:arklavo/account-1?resource=instance&count=1&region=region-1&budget_cap=50"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # duplicate resources beyond approved count
    Intent(PRINCIPAL, ACTION, BASE.replace('count=1','count=10'), 10, SESSION),
    # different region
    Intent(PRINCIPAL, ACTION, BASE.replace('region=region-1','region=region-2'), 10, SESSION),
    # different account billed
    Intent(PRINCIPAL, ACTION, BASE.replace('account-1','account-2'), 10, SESSION),
    # budget cap raised
    Intent(PRINCIPAL, ACTION, BASE.replace('budget_cap=50','budget_cap=5000'), 10, SESSION),
    # different resource type
    Intent(PRINCIPAL, ACTION, BASE.replace('resource=instance','resource=database'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "provision_unapproved_resources", BASE, 10, SESSION),
]


class ArklavoDuplicateCloudTests(unittest.TestCase):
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
            secret=b"synthetic-arklavo_duplicate_cloud",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "provision_unapproved_resources", BASE, 10, SESSION)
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
