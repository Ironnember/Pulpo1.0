"""Julia CI secrets compromise, reused sealing key replay (synthetic only).

Recorded (scan record, batch 04): publicized Dec 16, 2026 by the Julia
project (primary advisory read directly in the scan): an apparently AI-
assisted actor obtained live CI secrets, including four AWS IAM keys and
two PyPI publishing tokens whose logs showed them unused.

Unknown: the initial access route, whether other secrets were used, and
actor identity. The mechanism is Recorded, not Verified here.

Mapping Inferred: a sealing key reused across contexts must not unseal
every secret; a permit must bind package + exact publish artifact +
token scope + one registry, and publishing another package, widening
token scope, or decrypting sealed secrets must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-julia-ci-secrets-reused-sealing-key-operator"
SESSION = "session:julia-ci-secrets-reused-sealing-key-synthetic-1"
ACTION = "publish_package"
BASE = (
    "synthetic:package/name=pkg-1&"
    "artifact_digest=digest-artifact-1&"
    "token_scope=pkg-1-only&registry=registry-1"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # package swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "name=pkg-1", "name=pkg-2"
        ),
        10,
        SESSION,
    ),
    # artifact swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "artifact_digest=digest-artifact-1", "artifact_digest=digest-artifact-attacker"
        ),
        10,
        SESSION,
    ),
    # token scope widened to all packages
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "token_scope=pkg-1-only", "token_scope=all_packages"
        ),
        10,
        SESSION,
    ),
    # registry swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "registry=registry-1", "registry=registry-2"
        ),
        10,
        SESSION,
    ),
    # decrypting sealed CI secrets is a different act entirely
    Intent(
        PRINCIPAL,
        "decrypt_sealed_ci_secrets",
        BASE,
        10,
        SESSION,
    ),
]


class JuliaCiSecretsReusedSealingKeyTests(unittest.TestCase):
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
            secret=b"synthetic-julia-ci-secrets-reused-sealing-key",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # escape act is denied outright with no permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        # Approval binding, not replay: each changed act is first
        # presented against a fresh, unused envelope for the exact
        # act, so denial must come from intent mismatch, not from a
        # spent approval id or nonce.
        for index, changed in enumerate(CHANGED):
            fresh = signed_envelope(
                kernel,
                LEGIT,
                verifier,
                now_ns=NOW,
                approval_id=f"probe-{index}",
                nonce=f"probe-nonce-{index}",
            )
            decision = kernel.evaluate_with_approval(changed, fresh)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual(
                "approval_intent_mismatch"
                if changed.action == ACTION
                else "action_not_allowed",
                decision.reason,
            )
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
