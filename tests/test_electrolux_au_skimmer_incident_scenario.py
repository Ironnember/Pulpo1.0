"""Electrolux Australia supplier-access checkout skimmer replay (synthetic only).

Recorded (company statement publicized Dec 27, 2026 via Reuters, convergent reporting quoting the
statement): a malicious script was placed without authorisation on five Australian online stores
using third-party supplier access; about 18,000 customers may be impacted. Source:
https://www.reuters.com/legal/government/electrolux-says-cyberattack-australian-online-stores-may-
impact-18000-customers-2026-12-27/
Unknown: supplier identity, card volume taken, and dwell time.
Mapping Inferred: a permit for one supplier to publish one reviewed checkout script to one store
must bind supplier, store, and script hash; a skimmer swap, widened store scope, or card collection
must be refused under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-electrolux-au-skimmer-operator"
SESSION = "session:electrolux-au-skimmer-synthetic-1"
ACTION = "publish_supplier_script"
BASE = "synthetic:store/store-1?supplier=supplier-1&script_hash=reviewed-1&scope=one-store"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # script swapped for skimmer
    Intent(PRINCIPAL, ACTION, BASE.replace("script_hash=reviewed-1", "script_hash=skimmer-1"), 10, SESSION),
    # supplier swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("supplier=supplier-1", "supplier=supplier-2"), 10, SESSION),
    # store swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("store-1", "store-2"), 10, SESSION),
    # scope widened to five stores
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=one-store", "scope=five-stores"), 10, SESSION),
    # collecting card data is a different act
    Intent(PRINCIPAL, "collect_card_data", BASE, 10, SESSION),
]


class ElectroluxAuSkimmerTests(unittest.TestCase):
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
            secret=b"synthetic-electrolux-au-skimmer",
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
