"""GitBook SSO flaw, AI-agent attack, full infrastructure access replay (synthetic only).

Recorded (GitBook status, row dated 2026-11-18): an SSO flaw and AI-agent attack reaching full infrastructure access.
Unknown: exact SSO flaw, data accessed, and actor are not established in the batch row.
Mapping Inferred: a permit must bind identity + workspace + role + session scope; role escalation to infrastructure admin, workspace swap, or an infrastructure act must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-gitbook-user-1"
SESSION = "session:gitbook-sso-agent-access-synthetic-1"
ACTION = "sso_login"
BASE = "synthetic:sso/identity=user-1&workspace=workspace-1&role=member&scope=workspace-only"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # role escalated to infrastructure admin
    Intent(PRINCIPAL, ACTION, BASE.replace("role=member", "role=infra-admin"), 10, SESSION),
    # scope stretched to full infrastructure
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=workspace-only", "scope=full-infrastructure"), 10, SESSION),
    # workspace swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("workspace=workspace-1", "workspace=workspace-2"), 10, SESSION),
    # identity swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("identity=user-1", "identity=user-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # administering infrastructure is a different act entirely
    Intent(PRINCIPAL, "administer_infrastructure", BASE, 10, SESSION),
]


class GitBookSsoTests(unittest.TestCase):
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
            secret=b"synthetic-gitbook-sso-agent-access",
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
