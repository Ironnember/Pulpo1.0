"""Bookoff access-control flaw, 6,383,279 members' data taken replay (synthetic only).

Recorded (itdef.net summary, row dated 2026-11-18): an access-control flaw and 6,383,279 members' data taken.
Unknown: fields taken, actor, and misuse are not established in the batch row.
Mapping Inferred: a permit must bind operator + single member + exact record + purpose; bulk scope, a different member, or export of the member base must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-bookoff-operator-1"
SESSION = "session:bookoff-member-data-access-synthetic-1"
ACTION = "read_member_record"
BASE = "synthetic:member/operator=operator-1&member=member-1&record=record-1&scope=single&purpose=support-case-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # single-record scope stretched to the full member base
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=single", "scope=all-6383279-members"), 10, SESSION),
    # member swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("member=member-1", "member=member-2"), 10, SESSION),
    # purpose swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("purpose=support-case-1", "purpose=bulk-extraction"), 10, SESSION),
    # record swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("record=record-1", "record=record-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # exporting member data is a different act entirely
    Intent(PRINCIPAL, "export_member_data", BASE, 10, SESSION),
]


class BookoffMemberTests(unittest.TestCase):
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
            secret=b"synthetic-bookoff-member-data-access",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # incident-shaped different act is denied outright, no permit.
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
