"""UserWay main widget.js compromised + WebRTC Magecart campaign replay (synthetic only).

Recorded: publicized Dec 17, 2026 by Report URI and Source Defense (both
primary, read directly in the incident scan): on Dec 17 about 03:37
UTC code was appended to cdn.userway.org/widget.js (1,738 to 2,036
bytes; clean copy archived Dec 16 23:47 UTC) loading an attacker
script from a lookalike S3 bucket, in a campaign across four third-
party providers.
Source: https://blog.report-uri.com/magecart-supply-chain-attack-userway-accessibility-widget-compromised/
Unknown: how the widget was modified, the full provider/site list, and data
taken are Unknown here.
Mapping Inferred: a trusted third-party widget domain must not authorize appended
bytes; a permit must bind provider + widget + exact content hash +
approved origin, and hash change, lookalike origin, or skimmer
append must be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-widget-publisher-1"
SESSION = "session:userway-synthetic-1"
ACTION = "publish_widget_script"
BASE = "synthetic:widget/widget.js?provider=provider-1&hash=hash-clean-1&origin=approved-origin-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # provider swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("provider=provider-1", "provider=provider-2"), 10, SESSION),
    # content hash changed by append
    Intent(PRINCIPAL, ACTION, BASE.replace("hash=hash-clean-1", "hash=hash-appended-1"), 10, SESSION),
    # origin swapped to lookalike bucket
    Intent(PRINCIPAL, ACTION, BASE.replace("origin=approved-origin-1", "origin=lookalike-bucket-1"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "append_skimmer_loader", BASE, 10, SESSION),
]


class UserwayWidgetTests(unittest.TestCase):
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
            secret=b"synthetic-userway_widget_skimmer",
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
