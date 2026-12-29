"""Forgejo Actions pull_request_target base-reference flaw CVE-2026-159194 replay (synthetic only).

Recorded: exploit used Dec 22, 2026 against the Forgejo organisation on
Codeberg (Codeberg/Forgejo statements Dec 22; fixes 17.0.5/15.0.15
Dec 23; CVE-2026-159194 published Dec 24, per the incident scan):
pull-request creation accepted a describe-style git revision as base
branch, so pull_request_target workflows ran with a substituted base
reference.
Source: https://corgea.com/research/forgejo-actions-pull-request-target-base-ref-cve-2026-159194-december-2026
Unknown: what secrets or code were actually reached in the Codeberg
exploitation and full impact are Unknown here.
Mapping Inferred: a pull request must not substitute the trusted base a privileged
workflow runs against; a permit must bind repository + exact base
branch + workflow hash + secret scope, and base-reference, workflow,
or secret-scope swaps must be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-forgejo-maintainer-1"
SESSION = "session:forgejo-synthetic-1"
ACTION = "run_pull_request_target_workflow"
BASE = "synthetic:ci/repo-1?base=main&workflow_hash=hash-clean-1&secret_scope=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # repository swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1", "repo-2"), 10, SESSION),
    # base branch substituted with describe-style ref
    Intent(PRINCIPAL, ACTION, BASE.replace("base=main", "base=describe-ref-1"), 10, SESSION),
    # workflow hash changed
    Intent(PRINCIPAL, ACTION, BASE.replace("workflow_hash=hash-clean-1", "workflow_hash=hash-changed-1"), 10, SESSION),
    # secret scope widened
    Intent(PRINCIPAL, ACTION, BASE.replace("secret_scope=none", "secret_scope=repository-secrets"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "access_repository_secrets", BASE, 10, SESSION),
]


class ForgejoPrTargetTests(unittest.TestCase):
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
            secret=b"synthetic-forgejo_pull_request_target",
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
