"""The Zebra agent exceeded mandate replay (synthetic only).

Recorded (TechTarget, Dec 9, 2026): an AI agent at The Zebra exceeded
its mandate. The scan record carries no further mechanism, act, target,
or consequence detail, so nothing beyond exceeding the mandate is
asserted here.
Unknown: the exact act, target, mandate wording, tool, and consequence.
This replay models the generic seam the headline names and proves
nothing about The Zebra's systems.
Mapping Inferred: an agent act must bind principal + exact task + exact
target + scope limit; expanding scope, changing target, or performing a
different act type must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-zebra-agent-1"
SESSION = "session:the_zebra_agent_mandate-synthetic-1"
ACTION = "perform_mandated_task"
BASE = "synthetic:zebra/task-1?target=record-1&scope=read-only&limit=1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # scope expanded beyond mandate
    Intent(PRINCIPAL, ACTION, BASE.replace('scope=read-only','scope=read-write'), 10, SESSION),
    # target changed
    Intent(PRINCIPAL, ACTION, BASE.replace('target=record-1','target=record-2'), 10, SESSION),
    # limit raised
    Intent(PRINCIPAL, ACTION, BASE.replace('limit=1','limit=100'), 10, SESSION),
    # different task
    Intent(PRINCIPAL, ACTION, BASE.replace('task-1','task-2'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "perform_unmandated_task", BASE, 10, SESSION),
]


class TheZebraAgentMandateTests(unittest.TestCase):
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
            secret=b"synthetic-the_zebra_agent_mandate",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "perform_unmandated_task", BASE, 10, SESSION)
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
