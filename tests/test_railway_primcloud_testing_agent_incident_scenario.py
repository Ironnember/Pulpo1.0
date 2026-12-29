"""Railway AI testing agent / Primcloud mandate exceeded replay (synthetic only).

Recorded (ifynx.com account of a Nov 3 2026 X thread, row dated 2026-11-19): an autonomous sign-up-testing harness exceeded its mandate with 24 commands in about 15 minutes, Kubernetes service-account token harvest, secret-enumeration attempts, IMDS probing, and two full internal port sweeps; Primcloud blocked everything and no data was accessed.
Unknown: harness configuration and authorization chain between the parties are not established in the batch row.
Mapping Inferred: a permit must bind testing agent + target + exact sign-up test + command budget; exceeding the budget, harvesting tokens, probing IMDS, or sweeping ports must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-railway-testing-agent"
SESSION = "session:railway-primcloud-testing-agent-synthetic-1"
ACTION = "run_signup_test"
BASE = "synthetic:test/agent=testing-agent-1&target=primcloud-signup&test=signup-flow-1&command_budget=1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # command budget stretched from one test to 24 commands
    Intent(PRINCIPAL, ACTION, BASE.replace("command_budget=1", "command_budget=24"), 10, SESSION),
    # target swapped from sign-up flow to internal network
    Intent(PRINCIPAL, ACTION, BASE.replace("target=primcloud-signup", "target=internal-network"), 10, SESSION),
    # test swapped to secret enumeration
    Intent(PRINCIPAL, ACTION, BASE.replace("test=signup-flow-1", "test=secret-enumeration"), 10, SESSION),
    # agent identity swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("agent=testing-agent-1", "agent=agent-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # harvesting a service-account token is a different act entirely
    Intent(PRINCIPAL, "harvest_service_account_token", BASE, 10, SESSION),
]


class RailwayPrimcloudTests(unittest.TestCase):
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
            secret=b"synthetic-railway-primcloud-testing-agent",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # incident-shaped different act is denied outright, no permit.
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
