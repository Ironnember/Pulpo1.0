"""DigiCert authorization flaw, unassigned accounts read customer archive replay (synthetic only).

Recorded (Mozilla Bugzilla 2084460, row dated 2026-11-18): an authorization flaw let unassigned accounts read a customer archive.
Unknown: affected customers, archive contents read, and whether the flaw was exploited beyond testing are not established in the batch row.
Mapping Inferred: a permit must bind account + assigned customer + exact archive + read-only scope; an unassigned account, a different customer, a different archive, or export must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-digicert-assigned-1"
SESSION = "session:digicert-unassigned-account-archive-synthetic-1"
ACTION = "read_customer_archive"
BASE = "synthetic:archive/account=assigned-1&customer=customer-1&archive=archive-1&scope=read-only"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # unassigned account reads under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE.replace("account=assigned-1", "account=unassigned-1"), 10, SESSION),
    # customer swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("customer=customer-1", "customer=customer-2"), 10, SESSION),
    # archive swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("archive=archive-1", "archive=archive-2"), 10, SESSION),
    # read-only scope stretched to export
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=read-only", "scope=export"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # deleting the archive is a different act entirely
    Intent(PRINCIPAL, "delete_customer_archive", BASE, 10, SESSION),
]


class DigiCertArchiveTests(unittest.TestCase):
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
            secret=b"synthetic-digicert-unassigned-account-archive",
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
