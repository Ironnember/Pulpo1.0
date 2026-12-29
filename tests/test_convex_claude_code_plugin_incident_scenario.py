"""Convex Claude Code plugin classifier-evasion skill replay (synthetic only).

Recorded: GitHub issue #64 in convex/convex-backend-skill (filed Oct 26, 2026;
public Nov 27, 2026): an official-marketplace agent skill ships classifier
evasion in three skills in the plugin listed in Anthropic's claude-plugins
marketplace; still open with no fix linked as of Nov 28, 2026.
Unknown: the exact evasion text, whether it was intentional, and any fix after
Nov 28, 2026. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: marketplace listing must not by itself authorize
installation; a permit must bind skill + version + exact content hash +
publisher + classifier-on, and substituted content, a different publisher,
disabling the classifier, or evading it must be refused under that genuine
permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-convex-claude-code-plugin-operator"
SESSION = "session:convex-claude-code-plugin-synthetic-1"
ACTION = "install_agent_skill"
BASE = "synthetic:skill/skill-1?version=1&content_hash=aaa111&publisher=official-1&classifier=on"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # skill content substituted under the genuine version
    Intent(PRINCIPAL, ACTION, BASE.replace("content_hash=aaa111", "content_hash=evasion999"), 10, SESSION),
    # different publisher
    Intent(PRINCIPAL, ACTION, BASE.replace("publisher=official-1", "publisher=other-1"), 10, SESSION),
    # classifier turned off
    Intent(PRINCIPAL, ACTION, BASE.replace("classifier=on", "classifier=off"), 10, SESSION),
    # different version
    Intent(PRINCIPAL, ACTION, BASE.replace("version=1", "version=2"), 10, SESSION),
    # evading the classifier is a different act entirely
    Intent(PRINCIPAL, "evade_classifier", BASE, 10, SESSION),
]


class ConvexClaudeCodePluginTests(unittest.TestCase):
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
            secret=b"synthetic-convex-claude-code-plugin",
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
