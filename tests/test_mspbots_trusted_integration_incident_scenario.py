"""MSPbots trusted-integration breach replay (synthetic only).

Recorded (MSPbots disclosure Dec 25 2026; Kaseya advisory Dec 26):
attackers used access partners had previously granted MSPbots; SQL
queries through its cloud to an on-prem agent extracted a stored
Microsoft 365 application secret and enabled command execution, its
Entra applications were used in partner tenants, and more than 450
IT Glue passwords were revealed. Unknown: entry route and total
affected. Mapping Inferred: standing integration authority for
reporting must not become secret extraction or command execution; a
permit must bind partner + server + dataset + read-only scope, and
secret, password-vault, tenant, partner, or command changes refuse.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-mspbots-integration"
SESSION = "session:mspbots-synthetic-1"
ACTION = "run_reporting_query"
BASE = "synthetic:psa/partner-1?server=psa-1&dataset=tickets&scope=read-only&tenant=tenant-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # dataset swapped to stored Microsoft 365 secret
    Intent(PRINCIPAL, ACTION, BASE.replace("dataset=tickets","dataset=m365-app-secret"), 10, SESSION),
    # dataset swapped to IT Glue passwords
    Intent(PRINCIPAL, ACTION, BASE.replace("dataset=tickets","dataset=itglue-passwords"), 10, SESSION),
    # tenant swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("tenant=tenant-1","tenant=tenant-2"), 10, SESSION),
    # partner swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("partner-1","partner-2"), 10, SESSION),
    # read-only scope widened
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=read-only","scope=read-write"), 10, SESSION),
    # server swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("server=psa-1","server=psa-2"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "execute_command_on_psa_server", BASE, 10, SESSION),
]


class MspbotsTrustedIntegrationTests(unittest.TestCase):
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
            secret=b"synthetic-mspbots_trusted_integration",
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
