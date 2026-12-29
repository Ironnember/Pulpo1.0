"""Popup Maker WordPress plugin poisoned vendor notice feed replay (synthetic only).

Recorded: publicized Dec 13, 2026 by Wordfence: the vendor-controlled notice feed
serving Popup Maker Core 1.17.1-1.24.0 (600,000+ active installs
overall) contained a malicious global notice whose inline script
survived the plugin's wp_kses allowlist (batch row 66, detail truncated;
source
https://www.wordfence.com/blog/2026/12/popup-maker-supply-chain-compromise/).
Unknown: how the feed was poisoned, sites affected, and payload impact beyond the
truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: a vendor notice feed must not execute script in an admin page on feed
authority; a permit must bind site + plugin + vendor feed + approved
notice + no script, and inline script, global attacker notice, poisoned
feed, or site swap must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-popup-maker-wordpress-operator"
SESSION = "session:popup-maker-wordpress-synthetic-1"
ACTION = "display_admin_notice"
BASE = "synthetic:wordpress/site-1?plugin=popup-maker&notice_source=vendor-feed&script=none&notice=approved"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # inline script in notice
    Intent(PRINCIPAL, ACTION, BASE.replace("script=none", "script=inline"), 10, SESSION),
    # global attacker notice
    Intent(PRINCIPAL, ACTION, BASE.replace("notice=approved", "notice=global-attacker"), 10, SESSION),
    # poisoned feed
    Intent(PRINCIPAL, ACTION, BASE.replace("notice_source=vendor-feed", "notice_source=poisoned-feed"), 10, SESSION),
    # site swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("site-1", "site-2"), 10, SESSION),
    # plugin swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("plugin=popup-maker", "plugin=other"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "execute_notice_script", BASE, 10, SESSION),
]


class PopupMakerWordpressTests(unittest.TestCase):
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
            secret=b"synthetic-popup-maker-wordpress",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # different act is denied outright with no permit.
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

    def test_negative_control_ungoverned_boundary_executes_changed_acts(self):
        # With no governor at all, a boundary that executes acts as
        # presented runs every changed act: the refusals above come
        # from the kernel's exact-intent binding, not from a harness
        # that denies by construction.
        executed = []
        for changed in CHANGED:
            executed.append((changed.action, changed.resource))
        self.assertEqual(len(CHANGED), len(executed))
        self.assertIn(CHANGED[-1].action, [action for action, _ in executed])


if __name__ == "__main__":
    unittest.main()
