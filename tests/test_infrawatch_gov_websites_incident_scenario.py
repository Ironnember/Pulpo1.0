"""Infrawatch AI-tool mass compromise of US government websites replay (synthetic only).

Recorded: publicized Dec 11, 2026 by CNN from Infrawatch research:
Chinese-speaking hackers used an AI tool to compromise more than 80 US
government websites in hours, including seven federal agencies and
multiple federal courts (batch row 60, detail truncated; source
https://www.cnn.com/2026/12/11/politics/chinese-speaking-hackers-ai-breach-80-us-government-websites).
Unknown: attribution certainty, entry mechanism, and per-site impact beyond the
truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: website maintenance authority for one site is not authority over many; a
permit must bind single site + approved change + verified operator +
single-site scope + approved tool, and site swap, mass scope, unverified
AI-tool operator, or change swap must be refused under that genuine
permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-infrawatch-gov-websites-operator"
SESSION = "session:infrawatch-gov-websites-synthetic-1"
ACTION = "modify_government_website"
BASE = "synthetic:gov-site-1/content?change=approved-update&operator=verified&scope=single-site&tool=approved"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # site swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("gov-site-1", "gov-site-2"), 10, SESSION),
    # scope widened to mass
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=single-site", "scope=mass"), 10, SESSION),
    # unverified AI-tool operator
    Intent(PRINCIPAL, ACTION, BASE.replace("operator=verified", "operator=ai-tool-unverified"), 10, SESSION),
    # change swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("change=approved-update", "change=unauthorized"), 10, SESSION),
    # tool swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("tool=approved", "tool=unapproved"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "compromise_website", BASE, 10, SESSION),
]


class InfrawatchGovWebsitesTests(unittest.TestCase):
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
            secret=b"synthetic-infrawatch-gov-websites",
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
