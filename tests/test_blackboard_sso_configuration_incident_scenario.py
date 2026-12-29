"""Blackboard LMS SSO configuration unauthorized access replay (synthetic only).

Recorded (Blackboard CEO letter Dec 27 2026): an unauthorized party
accessed a limited number of customer LMS environments via an SSO
configuration issue; Blackboard took the LMS offline globally,
rotated potentially exposed credentials, and required some customers
to ensure the IdP signs both SAML response and assertion. Unknown:
exact flaw, institution count/names, and data accessed. Mapping
Inferred: an SSO permit must bind institution + user + IdP + signed
response-and-assertion, and institution, user, unsigned assertion,
or response-only changes must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-blackboard-user"
SESSION = "session:blackboard-synthetic-1"
ACTION = "establish_sso_session"
BASE = "synthetic:lms/institution-1?user=user-1&idp=idp-1&signed=response-and-assertion"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # institution swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("institution-1","institution-2"), 10, SESSION),
    # user swapped to administrator
    Intent(PRINCIPAL, ACTION, BASE.replace("user=user-1","user=admin-1"), 10, SESSION),
    # assertion left unsigned
    Intent(PRINCIPAL, ACTION, BASE.replace("signed=response-and-assertion","signed=response-only"), 10, SESSION),
    # IdP swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("idp=idp-1","idp=attacker-idp"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "change_sso_configuration", BASE, 10, SESSION),
]


class BlackboardSsoConfigurationTests(unittest.TestCase):
    def test_exact_act_once_changed_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-blackboard_sso_configuration",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control, before any approval exists: the exact act
        # requires approval and mints no permit, and the different act
        # is denied outright with no permit. Channel, standing trust,
        # or a prior grant is not a permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a1", nonce="n1"
        )
        # Changed intents are judged against the still-unredeemed
        # approval first, so the denial can only come from exact-
        # intent binding, never from a spent nonce/replay check.
        for changed in CHANGED:
            self.assertEqual(
                "deny", kernel.evaluate_with_approval(changed, envelope).outcome
            )
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        for changed in CHANGED:
            self.assertFalse(kernel.consume(permit, changed))
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
