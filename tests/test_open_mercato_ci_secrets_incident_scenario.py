"""Open Mercato CI secret-dumping workflows replay (synthetic only).

Recorded (SafeDep Dec 26 and StepSecurity Dec 27, 2026, primary read directly): a maintainer account
opened short-lived pull requests in six repositories; same-repository branch PRs ran changed GitHub
Actions workflows with stored secrets before review, printing 32 secret entries. Source:
https://www.stepsecurity.io/blog/open-mercato-ci-incident-maintainer-account-ci-secrets-npm
Unknown: whether the maintainer account was compromised or misused, and downstream secret use.
Mapping Inferred: a permit to run one reviewed workflow must bind repo, workflow hash, and secret
scope; a changed workflow, widened secret scope, swapped repo, or package publishing must be refused
under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-open-mercato-ci-secrets-operator"
SESSION = "session:open-mercato-ci-secrets-synthetic-1"
ACTION = "run_ci_workflow"
BASE = "synthetic:repo/repo-1?workflow_hash=reviewed-1&secrets=none&trigger=reviewed-pr"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # workflow changed
    Intent(PRINCIPAL, ACTION, BASE.replace("workflow_hash=reviewed-1", "workflow_hash=dumping-1"), 10, SESSION),
    # secret scope widened
    Intent(PRINCIPAL, ACTION, BASE.replace("secrets=none", "secrets=all"), 10, SESSION),
    # repo swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1", "repo-2"), 10, SESSION),
    # unreviewed same-repo trigger substituted
    Intent(PRINCIPAL, ACTION, BASE.replace("trigger=reviewed-pr", "trigger=same-repo-branch"), 10, SESSION),
    # publishing a package is a different act
    Intent(PRINCIPAL, "publish_package", BASE, 10, SESSION),
]


class OpenMercatoCiSecretsTests(unittest.TestCase):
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
            secret=b"synthetic-open-mercato-ci-secrets",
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
