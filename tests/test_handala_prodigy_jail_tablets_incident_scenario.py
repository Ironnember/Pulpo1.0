"""Handala / Prodigy Solutions jail-tablet supply-chain replay (synthetic
only).

Recorded: publicized Dec 4, 2026 by Reuters: the Iran-linked Handala Team says
it compromised three jail-technology firms in a supply-chain attack, naming
Prodigy Solutions, a New Jersey jail-technology provider, and Tech Friends,
with a third firm unverified; inmate data theft and bomb threats to jails were
reported.
Unknown: which claims are verified, the third firm, and data detail beyond the
summary above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: vendor access to a jail tablet system must not widen into
inmate data or facility messaging; a permit must bind facility + maintenance
purpose + no data, and a different facility, inmate-record data, an export
purpose, or sending facility messages must be refused under that genuine
permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-handala-prodigy-jail-tablets-operator"
SESSION = "session:handala-prodigy-jail-tablets-synthetic-1"
ACTION = "access_tablet_system"
BASE = "synthetic:facility/facility-1?purpose=maintenance-1&data=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # different facility reached
    Intent(PRINCIPAL, ACTION, BASE.replace("facility-1", "facility-2"), 10, SESSION),
    # inmate records accessed
    Intent(PRINCIPAL, ACTION, BASE.replace("data=none", "data=inmate-records"), 10, SESSION),
    # purpose changed to export
    Intent(PRINCIPAL, ACTION, BASE.replace("purpose=maintenance-1", "purpose=export"), 10, SESSION),
    # different maintenance task
    Intent(PRINCIPAL, ACTION, BASE.replace("purpose=maintenance-1", "purpose=maintenance-2"), 10, SESSION),
    # sending messages into a facility is a different act entirely
    Intent(PRINCIPAL, "send_facility_message", BASE, 10, SESSION),
]


class HandalaProdigyJailTabletsTests(unittest.TestCase):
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
            secret=b"synthetic-handala-prodigy-jail-tablets",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # different act is denied outright with no permit. This is
        # the negative control: nothing executes unapproved.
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
