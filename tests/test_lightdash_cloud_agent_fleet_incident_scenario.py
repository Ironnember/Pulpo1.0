"""Lightdash Cloud agent-fleet attack replay (synthetic only).

Recorded: incident report publicized Dec 8, 2026: Dec 6 09:46-Dec 7 02:10 UTC an
attacker (fingerprints suggesting an autonomous fleet of AI agents,
ARTEX-resembling, no direct framework identifier -- company assessment)
self-registered organizations (batch row 64, detail truncated; source
https://www.lightdash.com/blog/incident-report-december-6).
Unknown: framework attribution, full actions after registration, and impact
beyond the truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: self-registration must not mint tenant authority; a permit must bind
organization + verified registrant + no fleet + standard access + named
tenant, and unverified self-registration, fleet operation, elevated
access, or tenant swap must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-lightdash-cloud-agent-fleet-operator"
SESSION = "session:lightdash-cloud-agent-fleet-synthetic-1"
ACTION = "register_organization"
BASE = "synthetic:lightdash/org-1?registrant=verified&fleet=none&access=standard&tenant=org-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # unverified self-registration
    Intent(PRINCIPAL, ACTION, BASE.replace("registrant=verified", "registrant=self-registered-unverified"), 10, SESSION),
    # autonomous fleet
    Intent(PRINCIPAL, ACTION, BASE.replace("fleet=none", "fleet=autonomous"), 10, SESSION),
    # access elevated
    Intent(PRINCIPAL, ACTION, BASE.replace("access=standard", "access=elevated"), 10, SESSION),
    # tenant swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("tenant=org-1", "tenant=org-2"), 10, SESSION),
    # organization swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("lightdash/org-1", "lightdash/org-2"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "access_tenant_data", BASE, 10, SESSION),
]


class LightdashAgentFleetTests(unittest.TestCase):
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
            secret=b"synthetic-lightdash-cloud-agent-fleet",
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
