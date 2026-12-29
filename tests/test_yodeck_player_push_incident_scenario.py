"""Yodeck cloud / Players unauthorized app push replay (synthetic only).

Recorded (Yodeck primary incident report publicized Dec 20, 2026, updated Dec 23, read directly): on
Dec 19, 2026 an unauthorized party gained access to Yodeck cloud infrastructure and pushed an
unauthorized app to Yodeck Players, blanking screens. Source: https://www.yodeck.com/security-
incident-december-2026/
Unknown: entry route, full player count, and whether data was taken.
Mapping Inferred: a permit to push one approved app must bind app hash and player group; a swapped
app, widened fleet, changed channel, or cloud-admin act must be refused under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-yodeck-player-push-operator"
SESSION = "session:yodeck-player-push-synthetic-1"
ACTION = "push_player_app"
BASE = "synthetic:players/group-1?app_hash=approved-1&channel=release"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # app swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("app_hash=approved-1", "app_hash=unauthorized-1"), 10, SESSION),
    # fleet widened
    Intent(PRINCIPAL, ACTION, BASE.replace("group-1", "all-players"), 10, SESSION),
    # channel changed
    Intent(PRINCIPAL, ACTION, BASE.replace("channel=release", "channel=debug"), 10, SESSION),
    # blanking screens is a different act
    Intent(PRINCIPAL, "blank_screens", BASE, 10, SESSION),
]


class YodeckPlayerPushTests(unittest.TestCase):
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
            secret=b"synthetic-yodeck-player-push",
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
