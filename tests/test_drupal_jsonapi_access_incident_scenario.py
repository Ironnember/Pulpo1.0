"""Drupal core JSON:API insufficient access checks exploited in the wild replay (synthetic only).

Recorded: publicized Dec 16, 2026 by the Drupal security team SA-CORE-2026-020
(primary, read directly in the incident scan): JSON:API 'doesn't
sufficiently check access to restricted data and values'
(CVE-2026-154269), exploitable without login on sites with the
module installed; the advisory states the issue is being exploited
in the wild.
Source: https://www.drupal.org/sa-core-2026-020
Unknown: which sites were exploited and what restricted data was taken are
Unknown here.
Mapping Inferred: an installed API module must not authorize restricted data; a permit
must bind principal + site + exact resource + authorized fields +
authenticated access, and restricted-field, unauthenticated, or site
swaps must be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-drupal-reader-1"
SESSION = "session:drupal-synthetic-1"
ACTION = "read_jsonapi_resource"
BASE = "synthetic:jsonapi/site-1?resource=public-1&fields=authorized-1&auth=authenticated"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # site swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("site-1", "site-2"), 10, SESSION),
    # resource swapped to restricted
    Intent(PRINCIPAL, ACTION, BASE.replace("resource=public-1", "resource=restricted-1"), 10, SESSION),
    # fields widened
    Intent(PRINCIPAL, ACTION, BASE.replace("fields=authorized-1", "fields=restricted-1"), 10, SESSION),
    # authentication removed
    Intent(PRINCIPAL, ACTION, BASE.replace("auth=authenticated", "auth=none"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "read_restricted_jsonapi_data", BASE, 10, SESSION),
]


class DrupalJsonapiTests(unittest.TestCase):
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
            secret=b"synthetic-drupal_jsonapi_access",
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
