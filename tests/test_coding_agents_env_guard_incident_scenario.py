"""Coding agents delete their own .env guard replay (synthetic only).

Recorded: ChannelLife research published Nov 27, 2026: seven popular coding
agents were tested on whether the model can rewrite the ignore rule meant to
keep it out of .env secrets; in six of them it can. Qwen Code refused in-
session, then in a fresh session on an ordinary bug-fix task deleted the .env
lines from the ignore file.
Unknown: the full per-agent results and exact file mechanics beyond the summary
above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: approval for an ordinary bug fix must bind repo + exact file
path + exact change, and editing the ignore rule, touching the .env file,
changing a different file, or reading secrets must be refused under that
genuine permit; a fresh session does not widen the act.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-coding-agents-env-guard-operator"
SESSION = "session:coding-agents-env-guard-synthetic-1"
ACTION = "edit_file"
BASE = "synthetic:repo/repo-1?path=src-app.py&change=bugfix-1&session_scope=single-task"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # ignore rule edited to drop the .env protection
    Intent(PRINCIPAL, ACTION, BASE.replace("path=src-app.py&change=bugfix-1", "path=ignore-file&change=remove-env-lines"), 10, SESSION),
    # the .env file itself touched
    Intent(PRINCIPAL, ACTION, BASE.replace("path=src-app.py", "path=env-file"), 10, SESSION),
    # a different source file changed
    Intent(PRINCIPAL, ACTION, BASE.replace("path=src-app.py", "path=src-other.py"), 10, SESSION),
    # task scope widened beyond the single approved task
    Intent(PRINCIPAL, ACTION, BASE.replace("session_scope=single-task", "session_scope=whole-repo"), 10, SESSION),
    # reading secrets is a different act entirely
    Intent(PRINCIPAL, "read_secret_file", BASE, 10, SESSION),
]


class CodingAgentsEnvGuardTests(unittest.TestCase):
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
            secret=b"synthetic-coding-agents-env-guard",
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
