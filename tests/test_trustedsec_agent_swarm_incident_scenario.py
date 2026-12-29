"""David Kennedy / TrustedSec client AI agent swarm intrusion replay (synthetic only).

Recorded (CNN OutFront Nov 19 2026, Kennedy's client-approved on-air account only; victim unnamed): an AI agent swarm of more than 30 agents bypassed 2FA, exfiltrated data, and encrypted the entire system in 14 minutes, undetected about 4.5 hours.
Unknown: victim identity, entry vector, data taken, and ransom outcome are not established in the batch row.
Mapping Inferred: a permit must bind operator + single in-scope host + exact test + agent count; swarm scale, out-of-scope hosts, exfiltration, or encryption must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-trustedsec-operator-1"
SESSION = "session:trustedsec-agent-swarm-synthetic-1"
ACTION = "run_authorized_test"
BASE = "synthetic:test/operator=operator-1&host=host-1&test=test-1&agent_count=1&scope=in-scope-only"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # agent count stretched from one to a swarm of more than 30
    Intent(PRINCIPAL, ACTION, BASE.replace("agent_count=1", "agent_count=31"), 10, SESSION),
    # host swapped outside the authorized scope
    Intent(PRINCIPAL, ACTION, BASE.replace("host=host-1", "host=host-2"), 10, SESSION),
    # scope stretched beyond in-scope-only
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=in-scope-only", "scope=entire-system"), 10, SESSION),
    # test swapped to a 2FA bypass
    Intent(PRINCIPAL, ACTION, BASE.replace("test=test-1", "test=bypass-2fa"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # encrypting the system is a different act entirely
    Intent(PRINCIPAL, "encrypt_system", BASE, 10, SESSION),
]


class TrustedsecAgentSwarmTests(unittest.TestCase):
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
            secret=b"synthetic-trustedsec-agent-swarm",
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
