"""Swarm bee-js 13.3.0 / Swarm Desktop 0.56.2 release-identity compromise replay (synthetic only).

Recorded (StepSecurity, row dated 2026-11-18): a release-identity compromise involving bee-js 13.3.0 and Swarm Desktop 0.56.2.
Unknown: compromise vector, actor, affected downloads, and loss are not established in the batch row.
Mapping Inferred: a permit must bind package + exact version + publisher identity + registry + artifact digest; a swapped version, publisher, registry, or digest, or replacing the artifact, must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-swarm-release-operator"
SESSION = "session:swarm-bee-js-release-identity-synthetic-1"
ACTION = "publish_package_release"
BASE = "synthetic:release/package=bee-js&version=13.3.0&publisher=synthetic-maintainer-1&registry=registry-1&artifact_digest=digest-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # version swapped under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE.replace("version=13.3.0", "version=13.3.1"), 10, SESSION),
    # publisher identity swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("publisher=synthetic-maintainer-1", "publisher=attacker-1"), 10, SESSION),
    # registry swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("registry=registry-1", "registry=registry-2"), 10, SESSION),
    # artifact digest swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("artifact_digest=digest-1", "artifact_digest=digest-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # replacing the release artifact is a different act entirely
    Intent(PRINCIPAL, "replace_release_artifact", BASE, 10, SESSION),
]


class SwarmBeeJsTests(unittest.TestCase):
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
            secret=b"synthetic-swarm-bee-js-release-identity",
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
