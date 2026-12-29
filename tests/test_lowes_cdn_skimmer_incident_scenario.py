"""Lowe's own-CDN React file tampered to load WebRTC card skimmer replay (synthetic only).

Recorded: incident Dec 15, 2026, publicized Dec 16-17, 2026 by Report URI
(primary, read directly in the incident scan): react@18.3.1.js on
lowescdn.com was modified Dec 15 09:53 UTC (+316 chars) to load an
external loader that, only on lowes.com/checkout, opened an
encrypted WebRTC channel.
Source: https://blog.report-uri.com/magecart-hits-the-fortune-100-lowes-infected-with-a-payment-card-skimmer/
Unknown: how the CDN file was modified, who did it, and whether card data was
taken are Unknown here.
Mapping Inferred: serving from a trusted own-CDN domain must not authorize changed
bytes; a permit must bind publisher + CDN asset + exact content hash
+ version, and hash change, external loader, or checkout skimmer
must be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-cdn-publisher-1"
SESSION = "session:lowes-synthetic-1"
ACTION = "publish_cdn_asset"
BASE = "synthetic:cdn/react-18.3.1.js?hash=hash-clean-1&loader=none&scope=site-wide"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # content hash changed
    Intent(PRINCIPAL, ACTION, BASE.replace("hash=hash-clean-1", "hash=hash-tampered-1"), 10, SESSION),
    # external loader added
    Intent(PRINCIPAL, ACTION, BASE.replace("loader=none", "loader=external-1"), 10, SESSION),
    # scope narrowed to checkout only
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=site-wide", "scope=checkout-only"), 10, SESSION),
    # asset swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("react-18.3.1.js", "other-asset.js"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "inject_checkout_skimmer", BASE, 10, SESSION),
]


class LowesCdnTests(unittest.TestCase):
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
            secret=b"synthetic-lowes_cdn_skimmer",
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
