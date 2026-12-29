"""Interac administrative reporting-tools access replay (synthetic only).

Recorded: Interac's own statement (publicized Dec 5, 2026): an unauthorized
party using AI-assisted methods gained access to non-critical administrative
reporting tools used by some financial institutions for routine back-office
reporting; payment and verification services were stated not affected.
Unknown: the method, data reached, and institutions involved beyond the summary
above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: access to a reporting tool must not widen into broader data
or payment systems; a permit must bind tool + institution + routine scope +
aggregate data, and widened scope, a different institution, customer-record
data, or reaching payment systems must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-interac-admin-reporting-operator"
SESSION = "session:interac-admin-reporting-synthetic-1"
ACTION = "run_admin_report"
BASE = "synthetic:report/tool-1?institution=fi-1&scope=routine-back-office&data=aggregates"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # scope widened beyond routine reporting
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=routine-back-office", "scope=all-records"), 10, SESSION),
    # different institution
    Intent(PRINCIPAL, ACTION, BASE.replace("institution=fi-1", "institution=fi-2"), 10, SESSION),
    # customer records instead of aggregates
    Intent(PRINCIPAL, ACTION, BASE.replace("data=aggregates", "data=customer-records"), 10, SESSION),
    # different tool
    Intent(PRINCIPAL, ACTION, BASE.replace("tool-1", "tool-2"), 10, SESSION),
    # reaching payment or verification systems is a different act entirely
    Intent(PRINCIPAL, "access_payment_system", BASE, 10, SESSION),
]


class InteracAdminReportingTests(unittest.TestCase):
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
            secret=b"synthetic-interac-admin-reporting",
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
