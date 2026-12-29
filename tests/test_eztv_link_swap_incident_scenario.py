"""EZTV download-link swap replay (synthetic only).

Recorded (TorrentFreak, publicized Dec 26, 2026; researcher check of 500 listings via public API,
498 pointed to a malicious .zip named for the requested episode): nearly all EZTV magnet/.torrent
listings were swapped. Source: https://torrentfreak.com/popular-torrent-site-eztv-hacked-tv-shows-
replaced-with-windows-malware/
Unknown: entry route and download volume.
Mapping Inferred: a permit to publish one listing must bind listing, artifact type, and hash;
swapping in an executable archive, changing hash, or widening to all listings must be refused under
that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-eztv-link-swap-operator"
SESSION = "session:eztv-link-swap-synthetic-1"
ACTION = "publish_download_listing"
BASE = "synthetic:listing/listing-1?artifact=magnet&hash=reviewed-1&scope=one"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # artifact swapped to executable archive
    Intent(PRINCIPAL, ACTION, BASE.replace("artifact=magnet", "artifact=zip"), 10, SESSION),
    # hash changed
    Intent(PRINCIPAL, ACTION, BASE.replace("hash=reviewed-1", "hash=malware-1"), 10, SESSION),
    # listing swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("listing-1", "listing-2"), 10, SESSION),
    # scope widened to all listings
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=one", "scope=all"), 10, SESSION),
]


class EztvLinkSwapTests(unittest.TestCase):
    def test_exact_act_once_changed_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-eztv-link-swap",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit (negative control),
        # and the final changed act is denied or likewise gated with
        # no permit.
        decision = kernel.evaluate(LEGIT)
        self.assertEqual("require_approval", decision.outcome)
        self.assertIsNone(decision.permit)
        escape = kernel.evaluate(CHANGED[-1])
        self.assertIn(escape.outcome, ("deny", "require_approval"))
        self.assertIsNone(escape.permit)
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
