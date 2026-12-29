"""Reflectiz jsDelivr WebRTC skimmer loader on eight sites replay (synthetic only).

Recorded: publicized Dec 17, 2026 by Reflectiz (primary, read directly in the
incident scan): malicious JavaScript served from the genuine
cdn.jsdelivr.net domain was disguised as Vue/jQuery/Bootstrap
(personal GitHub accounts, repo names resembling library releases;
no evidence GitHub/jsDelivr/libraries were compromised) and loaded a
WebRTC skimmer on eight sites.
Source: https://www.reflectiz.com/blog/webrtc-skimmer-github-jsdelivr/
Unknown: the full site list, data taken, and operator identity are Unknown
here.
Mapping Inferred: a genuine CDN domain must not authorize lookalike packages; a permit
must bind site + library + pinned owner + version + exact hash, and
owner swap, hash change, or skimmer loader must be refused under
that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-site-operator-1"
SESSION = "session:reflectiz-synthetic-1"
ACTION = "serve_cdn_library"
BASE = "synthetic:cdn-library/vue?owner=official-owner-1&version=version-1&hash=hash-clean-1&site=site-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # package owner swapped to personal account
    Intent(PRINCIPAL, ACTION, BASE.replace("owner=official-owner-1", "owner=personal-account-1"), 10, SESSION),
    # version swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("version=version-1", "version=version-2"), 10, SESSION),
    # content hash changed
    Intent(PRINCIPAL, ACTION, BASE.replace("hash=hash-clean-1", "hash=hash-malicious-1"), 10, SESSION),
    # site swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("site=site-1", "site=site-2"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "serve_skimmer_loader", BASE, 10, SESSION),
]


class ReflectizJsdelivrTests(unittest.TestCase):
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
            secret=b"synthetic-reflectiz_jsdelivr_skimmer",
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
