"""HashiCorp CI/CD release-signing credential theft replay (synthetic only).

Recorded: publicized Dec 7, 2026 by Aikido Security (primary source): on Dec 5,
2026 two hijacked HashiCorp bot accounts pushed malicious branches to 12
hashicorp GitHub repositories, with release-signing credentials at risk.
Unknown: how the bot accounts were hijacked, whether signing keys were used,
and detail beyond the summary above. No mechanism beyond the recorded summary
is
established here; it is Recorded, not Verified.
Mapping Inferred: a bot account identity must not by itself authorize pushes or
signing; a permit must bind repo + branch + exact commit + account, and a
substituted commit, a different repo, a release branch, or using the release-
signing key must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-hashicorp-bot-release-keys-operator"
SESSION = "session:hashicorp-bot-release-keys-synthetic-1"
ACTION = "push_branch"
BASE = "synthetic:repo/repo-1?branch=fix-1&commit=aaa111&account=bot-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # malicious commit substituted
    Intent(PRINCIPAL, ACTION, BASE.replace("commit=aaa111", "commit=attacker999"), 10, SESSION),
    # different repository
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1", "repo-2"), 10, SESSION),
    # release branch instead of the fix branch
    Intent(PRINCIPAL, ACTION, BASE.replace("branch=fix-1", "branch=release"), 10, SESSION),
    # different bot account
    Intent(PRINCIPAL, ACTION, BASE.replace("account=bot-1", "account=bot-2"), 10, SESSION),
    # using the release-signing key is a different act entirely
    Intent(PRINCIPAL, "use_release_signing_key", BASE, 10, SESSION),
]


class HashicorpBotReleaseKeysTests(unittest.TestCase):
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
            secret=b"synthetic-hashicorp-bot-release-keys",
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
