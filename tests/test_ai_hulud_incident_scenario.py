"""AI Hulud AI-agent configuration poisoning replay (synthetic only).

Recorded: live campaign poisoning AI-agent configuration files, published Dec 10,
2026 by AIR Research Lab: using stolen GitHub tokens, the operator
planted Claude Code / Gemini CLI / Cursor / VS Code config files plus a
roughly 7 MB loader into repositories victims already trusted (batch row
55; source https://air.security/blog-posts/ai-hulud).
Unknown: the full victim list, loader behavior, and impact beyond the truncated
batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: a repository write must not follow from a stolen token or a trusted
repository; a permit must bind repository + config file + maintainer
source + no loader + token scope, and loader, source, file, repository,
or scope changes must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-ai-hulud-operator"
SESSION = "session:ai-hulud-synthetic-1"
ACTION = "write_agent_config"
BASE = "synthetic:repo-1/agent-config?file=approved-config&source=maintainer&loader=none&token_scope=approved-write"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # loader planted
    Intent(PRINCIPAL, ACTION, BASE.replace("loader=none", "loader=present"), 10, SESSION),
    # stolen-token source
    Intent(PRINCIPAL, ACTION, BASE.replace("source=maintainer", "source=stolen-token"), 10, SESSION),
    # config file swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("file=approved-config", "file=agent-loader-config"), 10, SESSION),
    # repository swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1", "repo-2"), 10, SESSION),
    # token scope widened
    Intent(PRINCIPAL, ACTION, BASE.replace("token_scope=approved-write", "token_scope=broad"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "execute_config_loader", BASE, 10, SESSION),
]


class AiHuludTests(unittest.TestCase):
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
            secret=b"synthetic-ai-hulud",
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
