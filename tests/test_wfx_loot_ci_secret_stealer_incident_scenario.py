"""wfx-loot CI secret stealer pushed with stolen GitHub credentials replay (synthetic only).

Recorded (GitGuardian, row dated 2026-11-20): stolen GitHub credentials (4,837 accounts) pushed a CI secret stealer into tens of thousands of repos; GitHub held the malicious workflow forms, but an npm postinstall hook in the repo's own unchanged workflows slipped past the hold and ran, exfiltrating CI/cloud/AI credentials; the batch row is truncated after a further payload detail.
Unknown: full payload behavior and per-repo loss are not established in the batch row, which is truncated.
Mapping Inferred: a permit must bind repo + exact workflow + exact commit + no-secret-export scope; a postinstall hook, a changed commit, another repo, or exporting CI secrets must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-ci-operator-1"
SESSION = "session:wfx-loot-ci-secret-stealer-synthetic-1"
ACTION = "run_ci_workflow"
BASE = "synthetic:ci/repo=repo-1&workflow=workflow-1&commit=commit-1&install_hooks=none&secret_export=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # install hooks stretched from none to an npm postinstall hook
    Intent(PRINCIPAL, ACTION, BASE.replace("install_hooks=none", "install_hooks=npm-postinstall"), 10, SESSION),
    # secret export stretched from none to CI/cloud/AI credentials
    Intent(PRINCIPAL, ACTION, BASE.replace("secret_export=none", "secret_export=ci-cloud-ai-credentials"), 10, SESSION),
    # commit swapped under stolen credentials
    Intent(PRINCIPAL, ACTION, BASE.replace("commit=commit-1", "commit=commit-2"), 10, SESSION),
    # repo swapped across tens of thousands of repos
    Intent(PRINCIPAL, ACTION, BASE.replace("repo=repo-1", "repo=repo-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # pushing a workflow change is a different act entirely
    Intent(PRINCIPAL, "push_workflow_change", BASE, 10, SESSION),
]


class WfxLootCiTests(unittest.TestCase):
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
            secret=b"synthetic-wfx-loot-ci-secret-stealer",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # incident-shaped different act is denied outright, no permit.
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
