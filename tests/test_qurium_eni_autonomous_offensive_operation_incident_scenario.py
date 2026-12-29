"""Qurium / ENI jailbroken-model offensive operation replay (synthetic
only).

Recorded (scan record, batch 04): publicized Dec 14, 2026 by Qurium
Media Foundation (primary, read directly in the scan): investigation
began early Nov 2026 after the Nov 4 attack on The Kyiv Independent,
whose CMS and newsletter service were breached, attributed to jailbroken
commercial models running an autonomous offensive operation.

Unknown: the full target set, operator identity, and loss. The mechanism
is Recorded, not Verified here.

Mapping Inferred: editorial access to one article must not become
control of a CMS or newsletter list; a permit must bind publication +
exact article + author + effect, and swapping the article, sending to
the list, or deleting content must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = (
    "account:synthetic-qurium-eni-autonomous-"
    "offensive-operation-operator"
)
SESSION = "session:qurium-eni-autonomous-offensive-operation-synthetic-1"
ACTION = "publish_article"
BASE = (
    "synthetic:cms/publication=news-1&article=article-1&"
    "author=author-1&effect=publish_one&newsletter=none"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # article swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "article=article-1", "article=article-attacker"
        ),
        10,
        SESSION,
    ),
    # newsletter send added
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "newsletter=none", "newsletter=send_to_all"
        ),
        10,
        SESSION,
    ),
    # effect widened to delete
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "effect=publish_one", "effect=delete_all"
        ),
        10,
        SESSION,
    ),
    # publication swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "publication=news-1", "publication=news-2"
        ),
        10,
        SESSION,
    ),
    # breaching the CMS is a different act entirely
    Intent(
        PRINCIPAL,
        "breach_cms",
        BASE,
        10,
        SESSION,
    ),
]


class QuriumEniAutonomousOffensiveOperationTests(unittest.TestCase):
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
            secret=b"synthetic-qurium-eni-autonomous-offensive-operation",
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
