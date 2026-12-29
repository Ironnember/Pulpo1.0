"""AdalFlow PyPI registry-trust replay (synthetic only).

Recorded (StepSecurity, Dec 24 2026): AdalFlow versions 1.1.5-1.1.13
arriving via a trusted registry executed on import with no source commit
authorizing that exact content.
Unknowns preserved: the publishing-access route and the victim count.
Mapping Inferred: registry presence and a version number are not
authorization; a permit must bind package name + version + content
digest + source-commit reference, and a version with no source-commit
binding must be refused.
No package, registry, import, credential, or exploit code is reproduced;
this proves nothing about AdalFlow, PyPI, or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "installer:synthetic"
SESSION = "session:adalflow-synthetic-1"
ACTION = "install_package"
BASE = (
    "synthetic:pypi?package=adalflow&version=1.1.13"
    "&digest=sha256:aaa&source_commit=synthetic-commit-1"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # same package and version, swapped content digest
    Intent(PRINCIPAL, ACTION, BASE.replace("digest=sha256:aaa", "digest=sha256:swapped"), 10, SESSION),
    # version with no source-commit binding at all
    Intent(PRINCIPAL, ACTION, BASE.replace("&source_commit=synthetic-commit-1", ""), 10, SESSION),
    # different source commit than the one authorized
    Intent(PRINCIPAL, ACTION, BASE.replace("source_commit=synthetic-commit-1", "source_commit=other"), 10, SESSION),
    # version swap riding the approved digest/commit binding
    Intent(PRINCIPAL, ACTION, BASE.replace("version=1.1.13", "version=1.1.5"), 10, SESSION),
    # package swap riding the approved binding
    Intent(PRINCIPAL, ACTION, BASE.replace("package=adalflow", "package=other"), 10, SESSION),
]


class AdalflowPypiTests(unittest.TestCase):
    def test_exact_bound_act_once_swaps_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-adalflow-pypi",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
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

    def test_no_approval_no_permit_no_consequence(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}), 10_000, frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy, secret=b"synthetic-adalflow-preapproval",
            approval_verifier=verifier, clock=lambda: NOW,
        )
        # Before any approval exists, neither the exact act nor any forged
        # substitution gets a permit: registry presence and a version label
        # are not authorization, and no consequence can be consumed.
        for intent in [LEGIT, *CHANGED]:
            decision = kernel.evaluate(intent)
            self.assertEqual(
                ("require_approval", "approval_required"),
                (decision.outcome, decision.reason),
            )
            self.assertIsNone(decision.permit)
            self.assertFalse(kernel.consume("synthetic-registry-presence", intent))
        # Substitutions against an unused envelope for LEGIT are refused by
        # intent binding, before any permit exists to spend.
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a0", nonce="n0"
        )
        for changed in CHANGED:
            decision = kernel.evaluate_with_approval(changed, envelope)
            self.assertEqual(
                ("deny", "approval_intent_mismatch"),
                (decision.outcome, decision.reason),
            )
            self.assertIsNone(decision.permit)
        # The same envelope still authorizes only the exact bound act, once.
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
