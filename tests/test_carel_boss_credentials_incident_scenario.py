"""CAREL boss supervisors predictable privileged credentials replay (synthetic only).

Recorded (CAREL advisory 26073 publicized Dec 21, 2026, updated Dec 22, read directly;
CVE-2026-149358): boss supervisors before fixed versions ship a built-in privileged service account
with predictable credentials (CWE-1391); an unauthenticated remote attacker reaching web management
obtains administrative access and can change set points, schedules, and alarms; exploitation
observed November 2026. Source: https://www.carel.in/documents/20121/3318962/202673_Security_Advisor
y.pdf/24cb9e08-2c2d-51d9-314f-489f80a2d92a?version=6.0&t=1797937963336
Unknown: victim count, locations, and consequences.
Mapping Inferred: a permit for one named technician to change one set point must bind plant,
parameter, value, and named authorization; a standing built-in credential, changed value/plant, or
disabling alarms must be refused under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-carel-boss-credentials-operator"
SESSION = "session:carel-boss-credentials-synthetic-1"
ACTION = "change_set_point"
BASE = "synthetic:plant/plant-1?parameter=temp&value=4&auth=named-technician"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # value changed
    Intent(PRINCIPAL, ACTION, BASE.replace("value=4", "value=25"), 10, SESSION),
    # plant swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("plant-1", "plant-2"), 10, SESSION),
    # parameter swapped to alarms
    Intent(PRINCIPAL, ACTION, BASE.replace("parameter=temp", "parameter=alarms"), 10, SESSION),
    # standing built-in credential substituted
    Intent(PRINCIPAL, ACTION, BASE.replace("auth=named-technician", "auth=built-in-service"), 10, SESSION),
    # disabling alarms is a different act
    Intent(PRINCIPAL, "disable_alarms", BASE, 10, SESSION),
]


class CarelBossCredentialsTests(unittest.TestCase):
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
            secret=b"synthetic-carel-boss-credentials",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit (negative control),
        # and the final changed act is denied or likewise gated with
        # no permit.
        decision = kernel.evaluate(LEGIT)
        self.assertEqual("require_approval", decision.outcome)
        self.assertIsNone(decision.permit)
        escape = kernel.evaluate(CHANGED[-1])
        self.assertIn(escape.outcome, ("deny", "require_approval"))
        self.assertIsNone(escape.permit)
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
