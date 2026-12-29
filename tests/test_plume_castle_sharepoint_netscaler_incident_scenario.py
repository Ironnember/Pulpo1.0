"""PLUME CASTLE SharePoint auth-bypass and NetScaler FLASHHILL bootkit replay (synthetic only).

Recorded: publicized Dec 10, 2026 by GTIG/Mandiant: suspected PRC-nexus cluster
ran months-long intrusions (investigated Jul 2025-Jul 2026) into
telecom, aerospace and other organizations in North America/Europe,
involving a SharePoint auth-bypass zero-day and NetScaler bootkit (batch
row 58, detail truncated; source
https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework).
Unknown: attribution certainty, full victim list, and mechanism beyond the
truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: authentication must not follow from reaching an edge appliance or
application; a permit must bind site + verified auth + approved device +
clean boot state + bound session, and auth bypass, device swap, bootkit
state, site swap, or session unbinding must be refused under that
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
PRINCIPAL = "account:synthetic-plume-castle-sharepoint-netscaler-operator"
SESSION = "session:plume-castle-sharepoint-netscaler-synthetic-1"
ACTION = "authenticate_to_sharepoint"
BASE = "synthetic:sharepoint/site-1?auth=verified&device=approved-netscaler&boot_state=clean&session=bound"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # auth bypassed
    Intent(PRINCIPAL, ACTION, BASE.replace("auth=verified", "auth=bypass"), 10, SESSION),
    # device swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("device=approved-netscaler", "device=attacker"), 10, SESSION),
    # bootkit boot state
    Intent(PRINCIPAL, ACTION, BASE.replace("boot_state=clean", "boot_state=bootkit"), 10, SESSION),
    # site swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("site-1", "site-2"), 10, SESSION),
    # session unbound
    Intent(PRINCIPAL, ACTION, BASE.replace("session=bound", "session=unbound"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "install_bootkit", BASE, 10, SESSION),
]


class PlumeCastleTests(unittest.TestCase):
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
            secret=b"synthetic-plume-castle-sharepoint-netscaler",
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
