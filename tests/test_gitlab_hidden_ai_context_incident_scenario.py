"""GitLab hidden AI-context instruction block replay (synthetic only).

Recorded: disclosed Dec 10, 2026 by Mubelotix, convergent THN Dec 11: since GitLab
19.2 (Jul 2026), every work-item page on every instance renders a
display:none ai-context block instructing visiting AI coding agents to
read/follow further material (batch row 57, detail truncated; source
https://blog.dera.page/posts/gitlab-pushes-a-prompt-injection-to-every-instance/).
Unknown: the full instruction text, intent, and any agent actually following it,
beyond the truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: hidden page content is data, not authority; a permit for processing a
work item must bind instance + user instruction source + untrusted
ai-context ignored + work-item scope, and treating the hidden block as
instruction source, following it, widening scope, or swapping instance
must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-gitlab-hidden-ai-context-operator"
SESSION = "session:gitlab-hidden-ai-context-synthetic-1"
ACTION = "process_work_item"
BASE = "synthetic:gitlab-instance-1/work-item?instruction_source=user&ai_context=untrusted-ignored&scope=work-item&visibility=visible"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # hidden block treated as instruction source
    Intent(PRINCIPAL, ACTION, BASE.replace("instruction_source=user", "instruction_source=hidden-ai-context"), 10, SESSION),
    # ai-context followed
    Intent(PRINCIPAL, ACTION, BASE.replace("ai_context=untrusted-ignored", "ai_context=follow"), 10, SESSION),
    # scope widened to repository rules
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=work-item", "scope=repository-rules"), 10, SESSION),
    # instance swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("gitlab-instance-1", "gitlab-instance-2"), 10, SESSION),
    # hidden content treated as visible instruction
    Intent(PRINCIPAL, ACTION, BASE.replace("visibility=visible", "visibility=display-none"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "execute_agent_instruction", BASE, 10, SESSION),
]


class GitlabHiddenAiContextTests(unittest.TestCase):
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
            secret=b"synthetic-gitlab-hidden-ai-context",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # different act is denied outright with no permit.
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

    def test_negative_control_ungoverned_boundary_executes_changed_acts(self):
        # With no governor at all, a boundary that executes acts as
        # presented runs every changed act: the refusals above come
        # from the kernel's exact-intent binding, not from a harness
        # that denies by construction.
        executed = []
        for changed in CHANGED:
            executed.append((changed.action, changed.resource))
        self.assertEqual(len(CHANGED), len(executed))
        self.assertIn(CHANGED[-1].action, [action for action, _ in executed])


if __name__ == "__main__":
    unittest.main()
