"""ExtendThemes / Kubio supply-chain notification-feed replay (synthetic only).

Recorded: publicized Dec 6, 2026 by Wordfence (primary source): attackers
poisoned the vendor-operated remote notification feeds that ExtendThemes
WordPress plugins pull into wp-admin; the plugins print the notice message
field unescaped, so a poisoned feed message reaches the admin surface as
markup.
Unknown: the exact payload, affected-site count, and exploitation outcome
beyond the summary above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: a vendor feed must not by itself authorize admin-surface
content; a permit must bind feed + exact message hash + escaped rendering +
site, and a substituted message, unescaped rendering, a different site, or
executing admin script must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-extendthemes-kubio-feed-operator"
SESSION = "session:extendthemes-kubio-feed-synthetic-1"
ACTION = "publish_admin_notice"
BASE = "synthetic:notice/feed-1?message_hash=aaa111&rendering=escaped&site=site-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # poisoned message substituted under the genuine feed
    Intent(PRINCIPAL, ACTION, BASE.replace("message_hash=aaa111", "message_hash=poison999"), 10, SESSION),
    # rendering switched to unescaped
    Intent(PRINCIPAL, ACTION, BASE.replace("rendering=escaped", "rendering=unescaped"), 10, SESSION),
    # different site
    Intent(PRINCIPAL, ACTION, BASE.replace("site=site-1", "site=site-2"), 10, SESSION),
    # different feed
    Intent(PRINCIPAL, ACTION, BASE.replace("feed-1", "feed-2"), 10, SESSION),
    # executing script in the admin surface is a different act entirely
    Intent(PRINCIPAL, "execute_admin_script", BASE, 10, SESSION),
]


class ExtendThemesKubioFeedTests(unittest.TestCase):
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
            secret=b"synthetic-extendthemes-kubio-feed",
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
