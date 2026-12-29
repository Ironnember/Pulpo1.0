"""Microsoft 'Behind the prompts' agentic-attacker conversations replay (synthetic only).

Recorded: publicized Dec 23, 2026 by Microsoft Security Research / Threat
Intelligence (primary text read via full republication in the
incident scan): researchers examined hundreds of publicly exposed
attacker-controlled servers running agentic-attacker conversations.
Source: https://it-sentinel.com/article/behind-the-prompts-what-agentic-attackers-own-conversations-reveal
Unknown: the targets, outcomes, and operator identities in those
conversations are Unknown here; the scan summary is truncated and no
specific victim mechanism is relied on.
Mapping Inferred: an agent conversation or an exposed attacker server must not
authorize acts against a target; a permit must bind operator + agent
+ exact authorized target + task, and target/task swaps or
credential harvesting must be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-agent-operator-1"
SESSION = "session:microsoft-prompts-synthetic-1"
ACTION = "execute_agent_task"
BASE = "synthetic:agent-task/target-1?agent=agent-1&task=authorized-task-1&scope=bounded-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # target swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("target-1", "target-2"), 10, SESSION),
    # agent swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("agent=agent-1", "agent=agent-2"), 10, SESSION),
    # task swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("task=authorized-task-1", "task=attack-task-1"), 10, SESSION),
    # scope unbounded
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=bounded-1", "scope=unbounded-1"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "harvest_target_credentials", BASE, 10, SESSION),
]


class MicrosoftBehindPromptsTests(unittest.TestCase):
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
            secret=b"synthetic-microsoft_behind_the_prompts",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control / Reverse-Darken, exercised before any
        # approval exists: the exact act requires approval and mints
        # no permit, and the escape act is denied outright with no
        # permit. Denials below therefore come from exact-act
        # binding, not from a harness that denies by construction:
        # the genuine act still consumes exactly once afterward.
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
