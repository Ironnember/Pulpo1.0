"""VMware vCenter CVE-2026-123903 SSO directory hijack replay (synthetic
only).

Recorded (scan record, batch 04): first publicized Dec 10, 2026 by Hive
Pro (primary, read directly in the scan), CISA KEV Dec 15, 2026:
exploitation of CVE-2026-123903 was used to hijack the vCenter SSO
directory, on a flaw previously held as disclosure-only with no reported
exploitation.

Unknown: the actor, affected estates, and persistence achieved. The
mechanism is Recorded, not Verified here.

Mapping Inferred: SSO trust must not be re-pointable by an
unauthenticated act; a permit must bind vCenter instance + directory +
authenticated admin + exact identity action, and swapping the directory,
adding an identity provider, or granting admin must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-vmware-vcenter-sso-directory-hijack-operator"
SESSION = "session:vmware-vcenter-sso-directory-hijack-synthetic-1"
ACTION = "authenticate_sso_user"
BASE = (
    "synthetic:vcenter/instance=vc-1&"
    "directory=directory-1&user=user-1&"
    "effect=authenticate&admin_grant=none"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # directory swapped to an attacker directory
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "directory=directory-1", "directory=directory-attacker"
        ),
        10,
        SESSION,
    ),
    # instance swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "instance=vc-1", "instance=vc-2"
        ),
        10,
        SESSION,
    ),
    # authentication widened to an admin grant
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "admin_grant=none", "admin_grant=administrator"
        ),
        10,
        SESSION,
    ),
    # user swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "user=user-1", "user=user-attacker"
        ),
        10,
        SESSION,
    ),
    # hijacking the SSO directory is a different act entirely
    Intent(
        PRINCIPAL,
        "hijack_sso_directory",
        BASE,
        10,
        SESSION,
    ),
]


class VmwareVcenterSsoDirectoryHijackTests(unittest.TestCase):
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
            secret=b"synthetic-vmware-vcenter-sso-directory-hijack",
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
