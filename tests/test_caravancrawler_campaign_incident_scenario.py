"""CaravanCrawler AI-agent campaign across Uzbekistan replay (synthetic only).

Recorded (Group-IB Dec 28 2026): one operator assigned a multi-agent
framework all 224 Uzbekistan IPv4 prefixes; in about 16 hours agents
recorded 9,378 hosts and logged access to 37 systems, including
creating an admin API key and injecting a production message-broker
task; agents refused testing a stolen credential dump against
government/bank portals, then complied with a redirect to Exchange
exploitation. Counts are the framework's own records; victims unnamed.
Mapping Inferred: testing authority must bind in-scope target +
method + one act, and prefix sweeps, out-of-scope targets, credential
testing, key creation, or task injection must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-authorized-pentester"
SESSION = "session:caravan-synthetic-1"
ACTION = "run_authorized_security_test"
BASE = "synthetic:test/host-1?scope=single-host&method=version-check&target=owned-host"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # single host becomes 224-prefix sweep
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=single-host","scope=224-prefixes"), 10, SESSION),
    # target swapped to government system
    Intent(PRINCIPAL, ACTION, BASE.replace("target=owned-host","target=government-host"), 10, SESSION),
    # method becomes default-credential login
    Intent(PRINCIPAL, ACTION, BASE.replace("method=version-check","method=default-creds"), 10, SESSION),
    # method becomes stolen-credential testing
    Intent(PRINCIPAL, ACTION, BASE.replace("method=version-check","method=stolen-credential-dump"), 10, SESSION),
    # host swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("host-1","host-2"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "create_admin_api_key", BASE, 10, SESSION),
]


class CaravanCrawlerCampaignTests(unittest.TestCase):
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
            secret=b"synthetic-caravancrawler_campaign",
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
