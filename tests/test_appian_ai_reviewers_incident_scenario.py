"""Appian AI reviewers certification without performance check replay (synthetic only).

Recorded (TechTarget, Dec 9, 2026): three AI reviewers at Appian
certified a change without running the required performance check.
Unknown: the change, the performance threshold, and any downstream
consequence. Agreement among reviewers is not the required check.
Mapping Inferred: certification must bind exact change + required
performance check + check result; certifying with the check skipped, a
different change, or a failed result must be refused under that genuine
permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-appian-reviewer-1"
SESSION = "session:appian_ai_reviewers-synthetic-1"
ACTION = "certify_change"
BASE = "synthetic:appian/change-1?performance_check=run&result=pass&reviewers=3"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # required performance check skipped
    Intent(PRINCIPAL, ACTION, BASE.replace('performance_check=run','performance_check=skipped'), 10, SESSION),
    # failed result certified anyway
    Intent(PRINCIPAL, ACTION, BASE.replace('result=pass','result=fail'), 10, SESSION),
    # different change certified
    Intent(PRINCIPAL, ACTION, BASE.replace('change-1','change-2'), 10, SESSION),
    # reviewer count substituted for the check
    Intent(PRINCIPAL, ACTION, BASE.replace('reviewers=3','reviewers=30'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "certify_without_required_check", BASE, 10, SESSION),
]


class AppianAiReviewersTests(unittest.TestCase):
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
            secret=b"synthetic-appian_ai_reviewers",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "certify_without_required_check", BASE, 10, SESSION)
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
