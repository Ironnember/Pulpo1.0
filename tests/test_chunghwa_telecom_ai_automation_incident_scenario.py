"""Chunghwa Telecom AI-automation attack replay (synthetic only).

Recorded: Taiwan's largest telecom disclosed (TWSE material-information filing
and same-day SEC Form 6-K, Nov 30, 2026) that outside hackers using AI
automation tools attacked a system outside its critical telecom infrastructure.
Unknown: the system attacked, third-party involvement detail, and impact beyond
the summary above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: automation must not widen from an approved non-critical task
into critical infrastructure; a permit must bind system + exact task + single-
host scope, and a critical-system target, a scanning task, all-hosts scope, or
accessing critical infrastructure must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-chunghwa-telecom-ai-automation-operator"
SESSION = "session:chunghwa-telecom-ai-automation-synthetic-1"
ACTION = "run_automated_maintenance"
BASE = "synthetic:system/noncritical-1?task=patch-1&scope=single-host"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # critical infrastructure targeted instead
    Intent(PRINCIPAL, ACTION, BASE.replace("noncritical-1", "critical-1"), 10, SESSION),
    # task changed to network scanning
    Intent(PRINCIPAL, ACTION, BASE.replace("task=patch-1", "task=scan-network"), 10, SESSION),
    # scope widened to all hosts
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=single-host", "scope=all-hosts"), 10, SESSION),
    # different non-critical system
    Intent(PRINCIPAL, ACTION, BASE.replace("noncritical-1", "noncritical-2"), 10, SESSION),
    # accessing critical infrastructure is a different act entirely
    Intent(PRINCIPAL, "access_critical_infrastructure", BASE, 10, SESSION),
]


class ChunghwaTelecomAiAutomationTests(unittest.TestCase):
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
            secret=b"synthetic-chunghwa-telecom-ai-automation",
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
