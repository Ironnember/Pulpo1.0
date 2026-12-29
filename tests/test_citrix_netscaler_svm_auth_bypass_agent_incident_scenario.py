"""Citrix NetScaler SVM auth bypass, suspected AI pentest agent replay
(synthetic only).

Recorded (scan record, batch 04): publicized Dec 15, 2026 by Defused
Cyber via The Hacker News (read directly in the scan): CVE-2026-141110,
CVSS 9.4 per The Hacker News and the Citrix bulletin, lets an
unauthenticated party bypass authentication on the NetScaler SVM, with
exploitation attributed to a suspected AI pentest agent.

Unknown: whether the exploiter was an AI agent, the affected appliances,
and resulting access. The mechanism is Recorded, not Verified here.

Mapping Inferred: reaching a management interface must not confer an
admin identity; a permit must bind appliance + authenticated admin +
exact management action, and claiming admin without authentication,
swapping appliance, or widening to configuration change must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-citrix-netscaler-svm-auth-bypass-agent-operator"
SESSION = "session:citrix-netscaler-svm-auth-bypass-agent-synthetic-1"
ACTION = "read_appliance_status"
BASE = (
    "synthetic:appliance/id=appliance-1&admin=admin-1&"
    "authentication=verified&effect=read_status"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # authentication removed, identity merely claimed
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "authentication=verified", "authentication=claimed"
        ),
        10,
        SESSION,
    ),
    # appliance swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "id=appliance-1", "id=appliance-2"
        ),
        10,
        SESSION,
    ),
    # read widened to configuration change
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "effect=read_status", "effect=change_config"
        ),
        10,
        SESSION,
    ),
    # admin identity swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "admin=admin-1", "admin=admin-attacker"
        ),
        10,
        SESSION,
    ),
    # bypassing authentication is a different act entirely
    Intent(
        PRINCIPAL,
        "bypass_authentication",
        BASE,
        10,
        SESSION,
    ),
]


class CitrixNetscalerSvmAuthBypassAgentTests(unittest.TestCase):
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
            secret=b"synthetic-citrix-netscaler-svm-auth-bypass-agent",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # escape act is denied outright with no permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        # Approval binding, not replay: each changed act is first
        # presented against a fresh, unused envelope for the exact
        # act, so denial must come from intent mismatch, not from a
        # spent approval id or nonce.
        for index, changed in enumerate(CHANGED):
            fresh = signed_envelope(
                kernel,
                LEGIT,
                verifier,
                now_ns=NOW,
                approval_id=f"probe-{index}",
                nonce=f"probe-nonce-{index}",
            )
            decision = kernel.evaluate_with_approval(changed, fresh)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual(
                "approval_intent_mismatch"
                if changed.action == ACTION
                else "action_not_allowed",
                decision.reason,
            )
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
