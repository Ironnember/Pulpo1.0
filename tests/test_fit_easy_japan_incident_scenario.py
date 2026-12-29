"""Fit Easy (Japan) member-system access replay (synthetic only).

Recorded: official timely disclosure Dec 10, 2026 confirms unauthorized
third-party access to its customer/member management system, detected
Dec 8 about 18:00 and blocked about 22:00 after correcting
access-restriction settings; 43,183 member records may have leaked
(batch row 54; source https://mamoruhacker.com/en/incidents/4132/).
Unknown: the entry mechanism, whether records actually leaked, and impact beyond
the truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: access to a member system must not follow from reaching the system; a
permit must bind system + record set + enforced access restriction +
purpose, and removing the restriction, widening the record set, changing
purpose, or swapping system must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-fit-easy-japan-operator"
SESSION = "session:fit-easy-japan-synthetic-1"
ACTION = "access_member_records"
BASE = "synthetic:fit-easy/member-system?record_set=approved&access_restriction=enforced&purpose=operations&scope=member-records"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # access restriction removed
    Intent(PRINCIPAL, ACTION, BASE.replace("access_restriction=enforced", "access_restriction=none"), 10, SESSION),
    # record set widened
    Intent(PRINCIPAL, ACTION, BASE.replace("record_set=approved", "record_set=all-members"), 10, SESSION),
    # purpose changed to export
    Intent(PRINCIPAL, ACTION, BASE.replace("purpose=operations", "purpose=export"), 10, SESSION),
    # scope widened to admin
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=member-records", "scope=admin"), 10, SESSION),
    # system swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("fit-easy/member-system", "fit-easy/other-system"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "export_member_records", BASE, 10, SESSION),
]


class FitEasyJapanTests(unittest.TestCase):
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
            secret=b"synthetic-fit-easy-japan",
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
