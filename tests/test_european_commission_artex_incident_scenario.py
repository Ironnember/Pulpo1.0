"""European Commission ARTEX cyber campaign replay (synthetic only).

Recorded (The Register Nov 19 2026; Commission spokesperson Thomas Regnier at the Nov 19 midday briefing): an AI-driven attack detected Oct 22 and confirmed Oct 26 2026, HR platform Sysper and medical-reimbursement system MyPMO taken offline with 10+ days disruption, tool identified by Politico/CERT-EU as ARTEX; the batch row is truncated after describing ARTEX further.
Unknown: data accessed or taken, actor, and full tool characterization are not established in the batch row, which is truncated.
Mapping Inferred: a permit must bind staff identity + exact system + own record + read scope; reaching the other named system, another person's record, or taking a system offline must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-commission-staff-1"
SESSION = "session:european-commission-artex-synthetic-1"
ACTION = "read_own_record"
BASE = "synthetic:record/identity=staff-1&system=sysper&record=own-hr-record&scope=read-own"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # system swapped from Sysper to MyPMO
    Intent(PRINCIPAL, ACTION, BASE.replace("system=sysper", "system=mypmo"), 10, SESSION),
    # record swapped to another person's record
    Intent(PRINCIPAL, ACTION, BASE.replace("record=own-hr-record", "record=other-hr-record"), 10, SESSION),
    # scope stretched beyond read-own
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=read-own", "scope=administer"), 10, SESSION),
    # identity swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("identity=staff-1", "identity=staff-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # taking a system offline is a different act entirely
    Intent(PRINCIPAL, "take_system_offline", BASE, 10, SESSION),
]


class EuropeanCommissionArtexTests(unittest.TestCase):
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
            secret=b"synthetic-european-commission-artex",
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
