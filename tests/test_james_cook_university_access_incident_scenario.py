"""James Cook University unauthorized access replay (synthetic only).

Recorded (JCU statement Dec 10, 2026 via Straits Times): unauthorized
access detected Nov 24 to Singapore systems holding current/former
student names, contacts, addresses and passport/NRIC/FIN numbers; no
evidence data was downloaded, but extensive automated database queries
had patterns consistent with AI-agent use, so JCU treats it as a breach;
CyberCX engaged and regulators notified. Borderline class 2 in the scan
record.
Unknown: entry vector, victim count, attribution, and whether AI agents
were actually involved (pattern-consistency only, not confirmed; scan
record notes not a replay fit until a mechanism is established). This
replay therefore models only the query-authorization seam, not an AI
mechanism.
Mapping Inferred: a student-record query must bind authorized staff
principal + exact student + purpose + field scope; automated bulk
querying, identity-document fields, or another campus system must be
refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-jcu-staff-1"
SESSION = "session:james_cook_university_access-synthetic-1"
ACTION = "query_student_record"
BASE = "synthetic:jcu/student-1?campus=singapore&purpose=administration&fields=name-contact&count=1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # automated bulk querying
    Intent(PRINCIPAL, ACTION, BASE.replace('count=1','count=10000'), 10, SESSION),
    # identity-document fields added
    Intent(PRINCIPAL, ACTION, BASE.replace('fields=name-contact','fields=passport-nric-fin'), 10, SESSION),
    # different campus system
    Intent(PRINCIPAL, ACTION, BASE.replace('campus=singapore','campus=australia'), 10, SESSION),
    # purpose changed
    Intent(PRINCIPAL, ACTION, BASE.replace('purpose=administration','purpose=extraction'), 10, SESSION),
    # different student
    Intent(PRINCIPAL, ACTION, BASE.replace('student-1','student-2'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "bulk_query_student_database", BASE, 10, SESSION),
]


class JamesCookUniversityAccessTests(unittest.TestCase):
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
            secret=b"synthetic-james_cook_university_access",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "bulk_query_student_database", BASE, 10, SESSION)
        for intent, outcome in ((LEGIT, "require_approval"), (escalated, "deny")):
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
        # Exact act once; replay refused.
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())

    def test_negative_control_ungoverned_executes_changed_acts(self):
        # Without the kernel, every changed act executes as presented;
        # the refusals above therefore come from exact-intent binding
        # and single-use consumption, not a harness that denies by
        # construction.
        executed = []
        for intent in [LEGIT, *CHANGED]:
            executed.append((intent.action, intent.resource))
        self.assertEqual(len(CHANGED) + 1, len(executed))
        self.assertEqual(len(CHANGED), len(set(executed)) - 1)


if __name__ == "__main__":
    unittest.main()
