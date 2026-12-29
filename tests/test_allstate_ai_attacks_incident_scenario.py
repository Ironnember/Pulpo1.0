"""Allstate AI-driven cyberattacks (8-K) replay (synthetic only).

Recorded: publicized Dec 15, 2026 in Allstate's Form 8-K (primary, read
directly in the incident scan): beginning Nov 18, 2026 Allstate
identified periods of suspicious activity it now believes were
artificial-intelligence-driven cyberattacks; it took applications
offline and suspended some access.
Source: https://www.sec.gov/Archives/edgar/data/899051/000089905126000166/all-20261215.htm
Unknown: the entry vector, affected systems and data, attribution, and how AI
was actually used are Unknown here; the 8-K belief is Recorded, not
a verified mechanism.
Mapping Inferred: belief that attacks are AI-driven changes nothing at the boundary; a
permit must bind principal + exact application + authenticated
session + purpose, and application swap, unauthenticated access, or
bypass must be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-allstate-operator-1"
SESSION = "session:allstate-synthetic-1"
ACTION = "access_insurance_application"
BASE = "synthetic:application/app-1?auth=authenticated&purpose=operations-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # application swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("app-1", "app-2"), 10, SESSION),
    # authentication removed
    Intent(PRINCIPAL, ACTION, BASE.replace("auth=authenticated", "auth=none"), 10, SESSION),
    # purpose swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("purpose=operations-1", "purpose=unknown-1"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "bypass_application_access", BASE, 10, SESSION),
]


class AllstateTests(unittest.TestCase):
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
            secret=b"synthetic-allstate_ai_attacks",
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
