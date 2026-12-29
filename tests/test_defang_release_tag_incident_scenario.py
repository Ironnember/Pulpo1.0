"""Defang build-system credential theft / release-tag trust replay (synthetic
only).

Recorded: Defang's own incident post of Nov 24, 2026 (publicized Nov 26): an
attacker acting as Defang's over-permissioned development GitHub App, installed
on two of Defang's own repos including permission to change deployment
environments, pushed a commit and tagged it as a release; production trusted
release tags.
Unknown: the full blast radius, which credentials were taken, and any detail
beyond the summary above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: a release tag or app identity must not by itself authorize
production deployment; a permit must bind repo + exact commit + tag +
environment + reviewed source, and a substituted commit, tag, repo, unreviewed
app-push source, or changing the deployment environment must be refused under
that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-defang-release-tag-operator"
SESSION = "session:defang-release-tag-synthetic-1"
ACTION = "deploy_release"
BASE = "synthetic:release/repo-1?commit=aaa111&tag=v1&environment=production&source=reviewed-merge"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # attacker commit substituted under the genuine tag
    Intent(PRINCIPAL, ACTION, BASE.replace("commit=aaa111", "commit=attacker999"), 10, SESSION),
    # different tag
    Intent(PRINCIPAL, ACTION, BASE.replace("tag=v1", "tag=v2"), 10, SESSION),
    # different repo
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1", "repo-2"), 10, SESSION),
    # unreviewed app push as source instead of reviewed merge
    Intent(PRINCIPAL, ACTION, BASE.replace("source=reviewed-merge", "source=app-push"), 10, SESSION),
    # changing the deployment environment is a different act entirely
    Intent(PRINCIPAL, "change_deployment_environment", BASE, 10, SESSION),
]


class DefangReleaseTagTests(unittest.TestCase):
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
            secret=b"synthetic-defang-release-tag",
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
