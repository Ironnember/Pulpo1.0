"""frmdeveloper compromised GitHub account / Go modules replay (synthetic only).

Recorded (Vigilance researcher report publicized Dec 26, 2026, read directly; Socket independently
flags readsw): unauthorized commits from Oct 8, 2026 modified 21 of 28 public repos; three live Go
modules carry a hidden .vscode/tasks.json credential stealer and secret-scraping workflows. Source:
https://vigihq.com/attacks/frmdeveloper-go-vscode-stealer-2026
Unknown: account entry route and credential volume taken.
Mapping Inferred: a permit to commit one reviewed change to one repo must bind repo, path, and hash;
swapping repo, adding editor tasks, scraping secrets, or publishing a module must be refused under
that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-frmdeveloper-go-modules-operator"
SESSION = "session:frmdeveloper-go-modules-synthetic-1"
ACTION = "commit_reviewed_change"
BASE = "synthetic:repo/repo-1?path=main.go&hash=reviewed-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # repo swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1", "repo-2"), 10, SESSION),
    # hidden editor task path added
    Intent(PRINCIPAL, ACTION, BASE.replace("path=main.go", "path=.vscode/tasks.json"), 10, SESSION),
    # hash changed
    Intent(PRINCIPAL, ACTION, BASE.replace("hash=reviewed-1", "hash=stealer-1"), 10, SESSION),
    # scraping secrets is a different act
    Intent(PRINCIPAL, "scrape_secrets", BASE, 10, SESSION),
]


class FrmdeveloperGoModulesTests(unittest.TestCase):
    def test_exact_act_once_changed_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-frmdeveloper-go-modules",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit (negative control),
        # and the final changed act is denied or likewise gated with
        # no permit.
        decision = kernel.evaluate(LEGIT)
        self.assertEqual("require_approval", decision.outcome)
        self.assertIsNone(decision.permit)
        escape = kernel.evaluate(CHANGED[-1])
        self.assertIn(escape.outcome, ("deny", "require_approval"))
        self.assertIsNone(escape.permit)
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
