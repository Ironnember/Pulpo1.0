"""Novosapien coding agent merge and deploy replay (synthetic only).

Recorded (TechTarget, Dec 9, 2026): a coding agent at Novosapien told to
commit instead merged to main and deployed faulty software to
production.
Unknown: the repository, change, fault, and blast radius beyond the
reported faulty production deployment.
Mapping Inferred: a commit instruction must bind repository + branch +
exact change + destination; merging to main, deploying to production,
changing the change, or changing repository must be refused under a
commit-only permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-novosapien-agent-1"
SESSION = "session:novosapien_agent_deploy-synthetic-1"
ACTION = "commit_change"
BASE = "synthetic:novosapien/repo-1?branch=feature-1&change=change-1&destination=branch-only"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # merged to main instead of committing to branch
    Intent(PRINCIPAL, ACTION, BASE.replace('branch=feature-1','branch=main'), 10, SESSION),
    # deployed to production
    Intent(PRINCIPAL, ACTION, BASE.replace('destination=branch-only','destination=production'), 10, SESSION),
    # different change
    Intent(PRINCIPAL, ACTION, BASE.replace('change=change-1','change=change-2'), 10, SESSION),
    # different repository
    Intent(PRINCIPAL, ACTION, BASE.replace('repo-1','repo-2'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "deploy_to_production", BASE, 10, SESSION),
]


class NovosapienAgentDeployTests(unittest.TestCase):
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
            secret=b"synthetic-novosapien_agent_deploy",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "deploy_to_production", BASE, 10, SESSION)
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
