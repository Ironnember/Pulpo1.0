"""Guardio PartyLine card-skimming operation replay (synthetic only).

Recorded (Guardio Labs, publicized Dec 24, 2026, primary read directly in the incident scan): a
PaperCut Payway deployment was one cut of 300+ payment pages in eight countries, with 1,698,885
jsDelivr loader requests Nov 10-Dec 18; the loader was disguised as a familiar library and waited
for a card field. Source: https://guard.io/labs/partyline---the-card-skimming-crew-behind-papercut-
on-300-payment-pages
Unknown: full victim list, card volume actually taken, and attribution beyond the reporting.
Mapping Inferred: a permit to publish one reviewed checkout script must bind store, page, script
hash, and source; a swapped loader, widened page scope, changed source, or card-field collection
must be refused under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-guardio-partyline-operator"
SESSION = "session:guardio-partyline-synthetic-1"
ACTION = "publish_checkout_script"
BASE = "synthetic:store/store-1?checkout_page=payway&script_hash=reviewed-1&source=vendor-cdn&scope=one-page"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # loader script swapped for a disguised one
    Intent(PRINCIPAL, ACTION, BASE.replace("script_hash=reviewed-1", "script_hash=loader-1"), 10, SESSION),
    # scope widened to hundreds of pages
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=one-page", "scope=all-pages"), 10, SESSION),
    # script source swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("source=vendor-cdn", "source=attacker-cdn"), 10, SESSION),
    # store swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("store-1", "store-2"), 10, SESSION),
    # collecting card fields is a different act
    Intent(PRINCIPAL, "collect_card_fields", BASE, 10, SESSION),
]


class GuardioPartylineTests(unittest.TestCase):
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
            secret=b"synthetic-guardio-partyline",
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
