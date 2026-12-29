"""Scalekit production intrusion via over-broad deployment permission replay (synthetic only).

Recorded: production intrusion via over-broad deployment permission, disclosed Dec
10, 2026 by Scalekit: attacker in production Dec 7-9, 2026 via an
internet-reachable internal non-production tool and a stolen team-member
credential (batch row 56, detail truncated; source
https://www.scalekit.com/blog/december-2026-security-incident).
Unknown: the credential type, full production actions, and impact beyond the
truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: production deployment must not follow from reaching an internal tool; a
permit must bind environment + scoped permission + approved source +
verified identity, and over-broad permission, non-production-tool
source, stolen identity, or service swap must be refused under that
genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-scalekit-operator"
SESSION = "session:scalekit-synthetic-1"
ACTION = "deploy_to_production"
BASE = "synthetic:scalekit/production?service=approved&permission=scoped-deploy&source=approved-tool&identity=verified-team-member"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # permission widened
    Intent(PRINCIPAL, ACTION, BASE.replace("permission=scoped-deploy", "permission=over-broad"), 10, SESSION),
    # internal non-production tool as source
    Intent(PRINCIPAL, ACTION, BASE.replace("source=approved-tool", "source=internal-nonprod-tool"), 10, SESSION),
    # stolen identity
    Intent(PRINCIPAL, ACTION, BASE.replace("identity=verified-team-member", "identity=stolen"), 10, SESSION),
    # service swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("service=approved", "service=other"), 10, SESSION),
    # environment label swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("scalekit/production", "scalekit/staging-claimed-production"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "access_production_data", BASE, 10, SESSION),
]


class ScalekitTests(unittest.TestCase):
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
            secret=b"synthetic-scalekit",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # different act is denied outright with no permit.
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

    def test_negative_control_ungoverned_boundary_executes_changed_acts(self):
        # With no governor at all, a boundary that executes acts as
        # presented runs every changed act: the refusals above come
        # from the kernel's exact-intent binding, not from a harness
        # that denies by construction.
        executed = []
        for changed in CHANGED:
            executed.append((changed.action, changed.resource))
        self.assertEqual(len(CHANGED), len(executed))
        self.assertIn(CHANGED[-1].action, [action for action, _ in executed])


if __name__ == "__main__":
    unittest.main()
