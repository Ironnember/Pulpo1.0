"""Parking.sg admin portal authorization failure replay (synthetic only).

Recorded (scan record, batch 04): first publicized Dec 14, 2026 by Open
Government Products (primary statement read directly in the scan),
technical postmortem Dec 15: on Dec 12, 2026 19:47-20:00 SGT an
authorization failure in the admin portal exposed administrative
capability beyond its intended scope.

Unknown: the exact records reached, whether data was taken, and full
root cause beyond the postmortem summary in the scan. The mechanism is
Recorded, not Verified here.

Mapping Inferred: being inside an admin portal must not authorize every
admin act; a permit must bind officer + exact record + read-only
purpose, and bulk export, another citizen's record, or modifying a fine
must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-parking-sg-admin-portal-authorization-operator"
SESSION = "session:parking-sg-admin-portal-authorization-synthetic-1"
ACTION = "read_parking_record"
BASE = (
    "synthetic:parking/record=record-1&officer=officer-1&"
    "effect=read_one&export=none"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # record swapped to another citizen
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "record=record-1", "record=record-2"
        ),
        10,
        SESSION,
    ),
    # read widened to bulk export
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "export=none", "export=all_records"
        ),
        10,
        SESSION,
    ),
    # read widened to modifying a fine
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "effect=read_one", "effect=waive_fine"
        ),
        10,
        SESSION,
    ),
    # officer identity swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "officer=officer-1", "officer=officer-unknown"
        ),
        10,
        SESSION,
    ),
    # exporting admin data is a different act entirely
    Intent(
        PRINCIPAL,
        "export_admin_data",
        BASE,
        10,
        SESSION,
    ),
]


class ParkingSgAdminPortalAuthorizationTests(unittest.TestCase):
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
            secret=b"synthetic-parking-sg-admin-portal-authorization",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # escape act is denied outright with no permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        # Approval binding, not replay: each changed act is first
        # presented against a fresh, unused envelope for the exact
        # act, so denial must come from intent mismatch, not from a
        # spent approval id or nonce.
        for index, changed in enumerate(CHANGED):
            fresh = signed_envelope(
                kernel,
                LEGIT,
                verifier,
                now_ns=NOW,
                approval_id=f"probe-{index}",
                nonce=f"probe-nonce-{index}",
            )
            decision = kernel.evaluate_with_approval(changed, fresh)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual(
                "approval_intent_mismatch"
                if changed.action == ACTION
                else "action_not_allowed",
                decision.reason,
            )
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
