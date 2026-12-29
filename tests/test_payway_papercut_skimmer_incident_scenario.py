"""Payway 'PaperCut' hosted card-form skimmer across about 80 US newspaper checkouts replay (synthetic only).

Recorded: publicized Nov 22, 2026 by Guardio Labs (primary, read directly in
the incident scan; updated Dec 14): on Nov 13, 2026 at 09:51 UTC one
script tag was added to Payway's hosted card form, serving a credit-
card stealer across about 80 US newspaper checkouts. Distinct from
the PaperCut NG/MF print-server incident.
Source: https://guard.io/labs/papercut---80-us-newspaper-websites-served-a-credit-card-stealer
Unknown: how the script tag was added, the full checkout list, and card data
taken are Unknown here.
Mapping Inferred: a hosted card form's trusted origin must not authorize an added
script; a permit must bind provider + card form + exact script hash
+ merchant site, and hash change, site swap, or skimmer injection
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
PRINCIPAL = "account:synthetic-payway-publisher-1"
SESSION = "session:payway-synthetic-1"
ACTION = "serve_hosted_card_form"
BASE = "synthetic:card-form/form-1?provider=provider-1&script_hash=hash-clean-1&site=newspaper-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # form swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("form-1", "form-2"), 10, SESSION),
    # script hash changed by added tag
    Intent(PRINCIPAL, ACTION, BASE.replace("script_hash=hash-clean-1", "script_hash=hash-skimmer-1"), 10, SESSION),
    # merchant site swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("site=newspaper-1", "site=newspaper-2"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "inject_card_skimmer", BASE, 10, SESSION),
]


class PaywayPapercutTests(unittest.TestCase):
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
            secret=b"synthetic-payway_papercut_skimmer",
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
