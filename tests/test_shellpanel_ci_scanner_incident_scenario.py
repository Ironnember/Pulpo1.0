"""Shellpanel December wave replay (synthetic only).

Recorded: publicized Dec 16, 2026 by GitGuardian (primary, read directly in
the incident scan): hijacked GitHub accounts ran a CI scanner
exploiting a cPanel auth bypass; the Dec 8-14 surge infected 144
additional repositories, with 937 dedicated scanning repos across
772 hijacked accounts.
Source: https://blog.gitguardian.com/shellpanel-github-ci-internet-scanner/
Unknown: how the accounts were hijacked, which targets were compromised
through the scanner, and full impact are Unknown here.
Mapping Inferred: a valid GitHub account and CI runner must not authorize external
scanning; a permit must bind account + repository + exact workflow
hash + internal target, and account/repo/workflow/target swaps or
external scanning must be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-github-account-1"
SESSION = "session:shellpanel-synthetic-1"
ACTION = "run_ci_workflow"
BASE = "synthetic:ci/repo-1?account=account-1&workflow_hash=hash-clean-1&target=internal-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # account swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("account=account-1", "account=hijacked-1"), 10, SESSION),
    # repository swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1", "scanning-repo-1"), 10, SESSION),
    # workflow hash changed
    Intent(PRINCIPAL, ACTION, BASE.replace("workflow_hash=hash-clean-1", "workflow_hash=hash-scanner-1"), 10, SESSION),
    # target moved external
    Intent(PRINCIPAL, ACTION, BASE.replace("target=internal-1", "target=external-cpanel-1"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "scan_external_cpanel", BASE, 10, SESSION),
]


class ShellpanelTests(unittest.TestCase):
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
            secret=b"synthetic-shellpanel_ci_scanner",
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
