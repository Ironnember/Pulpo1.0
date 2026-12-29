"""Chainalysis offensive-agentic access replay (synthetic only).

Recorded: disclosed Oct 30, 2026 (publicized Oct 30 / Nov 4, 2026): an external
actor using offensive agentic techniques gained unauthorized access to
Chainalysis systems; reporting described access tokens as part of the concern.
Unknown: the entry path, tokens reached, and data impact beyond the summary
above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: an agent session or token must not widen beyond its approved
scope; a permit must bind system + read scope + token audience, and admin
scope, a different token audience, a different system, or minting tokens must
be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-chainalysis-agentic-access-operator"
SESSION = "session:chainalysis-agentic-access-synthetic-1"
ACTION = "access_internal_system"
BASE = "synthetic:system/analytics-1?scope=read-case-1&token_audience=audience-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # scope widened to admin
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=read-case-1", "scope=admin"), 10, SESSION),
    # token presented to a different audience
    Intent(PRINCIPAL, ACTION, BASE.replace("token_audience=audience-1", "token_audience=audience-2"), 10, SESSION),
    # different system
    Intent(PRINCIPAL, ACTION, BASE.replace("analytics-1", "analytics-2"), 10, SESSION),
    # different case read
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=read-case-1", "scope=read-case-2"), 10, SESSION),
    # minting access tokens is a different act entirely
    Intent(PRINCIPAL, "mint_access_token", BASE, 10, SESSION),
]


class ChainalysisAgenticAccessTests(unittest.TestCase):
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
            secret=b"synthetic-chainalysis-agentic-access",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # different act is denied outright with no permit. This is
        # the negative control: nothing executes unapproved.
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
