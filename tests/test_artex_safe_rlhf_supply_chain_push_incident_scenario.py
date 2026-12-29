"""ARTEX agent supply-chain push at safe-rlhf and leiyu replay (synthetic
only).

Recorded (scan record, batch 04): publicized Dec 16, 2026 by SafeDep
(primary, read directly in the scan): Dec 16 11:57-12:08 UTC an ARTEX
pentest agent pushed six unsigned commits straight to main as past
contributor calico-1226 across PKU-Alignment/safe-rlhf and Sakura-
Path/leiyu, iterating dump/test/dump workflows.

Unknown: how the contributor identity was obtained, downstream installs,
and loss. The mechanism is Recorded, not Verified here.

Mapping Inferred: a past contributor identity must not carry unsigned
direct-to-main authority; a permit must bind repository + branch +
signed commit digest + author identity, and unsigned commits, another
repository, or a secret-dump workflow must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-artex-safe-rlhf-supply-chain-push-operator"
SESSION = "session:artex-safe-rlhf-supply-chain-push-synthetic-1"
ACTION = "push_signed_commit"
BASE = (
    "synthetic:git/repo=repo-1&branch=feature-1&"
    "commit_digest=digest-commit-1&signature=verified&"
    "author=author-1"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # signature removed
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "signature=verified", "signature=unsigned"
        ),
        10,
        SESSION,
    ),
    # branch widened to main
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "branch=feature-1", "branch=main"
        ),
        10,
        SESSION,
    ),
    # repository swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "repo=repo-1", "repo=repo-2"
        ),
        10,
        SESSION,
    ),
    # author impersonated
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "author=author-1", "author=past-contributor-1"
        ),
        10,
        SESSION,
    ),
    # commit swapped for a dump workflow
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "commit_digest=digest-commit-1", "commit_digest=digest-dump-workflow"
        ),
        10,
        SESSION,
    ),
    # pushing unsigned commits to main is a different act entirely
    Intent(
        PRINCIPAL,
        "push_unsigned_to_main",
        BASE,
        10,
        SESSION,
    ),
]


class ArtexSafeRlhfSupplyChainPushTests(unittest.TestCase):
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
            secret=b"synthetic-artex-safe-rlhf-supply-chain-push",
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
