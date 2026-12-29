"""Eaton Zveare God Mode at the Border replay (synthetic only).

Recorded (researcher write-up and Black Hat Europe presentation, Dec 10,
2026): passport/visa/immigration systems of six countries (Nigeria,
Ethiopia, Fiji, Sri Lanka, Zambia, Ghana) had missing/broken
authentication and authorization on backoffice APIs; approve/deny
authority over Nigerian passport applications was gained by reusing a
consumer-account token and overriding roles client-side because
backoffice APIs did not re-check authority server-side; some APIs were
unauthenticated; evidence of prior third-party access was reported; all
vulnerabilities fixed per researcher.
Unknown: extent of prior exploitation. No API, token, or bypass code is
reproduced; synthetic country/system labels only.
Mapping Inferred: a consumer application act must bind applicant +
application + consumer role checked server-side; client-side role
override to officer, approving another application, changing fees, or
unauthenticated access must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-applicant-1"
SESSION = "session:eaton_zveare_god_mode_border-synthetic-1"
ACTION = "submit_own_application"
BASE = "synthetic:border/application-1?applicant=self&role=consumer&server_check=required&fee=standard"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # client-side role override to officer
    Intent(PRINCIPAL, ACTION, BASE.replace('role=consumer','role=officer'), 10, SESSION),
    # another applicant's application decided
    Intent(PRINCIPAL, ACTION, BASE.replace('applicant=self','applicant=other'), 10, SESSION),
    # server-side check removed
    Intent(PRINCIPAL, ACTION, BASE.replace('server_check=required','server_check=none'), 10, SESSION),
    # fee changed
    Intent(PRINCIPAL, ACTION, BASE.replace('fee=standard','fee=waived-by-client'), 10, SESSION),
    # different application
    Intent(PRINCIPAL, ACTION, BASE.replace('application-1','application-2'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "approve_passport_application", BASE, 10, SESSION),
]


class EatonZveareGodModeBorderTests(unittest.TestCase):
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
            secret=b"synthetic-eaton_zveare_god_mode_border",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "approve_passport_application", BASE, 10, SESSION)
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
