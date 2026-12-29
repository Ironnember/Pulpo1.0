"""Okta O-UNC-103 ARTEX operator replay (synthetic only).

Recorded (Okta Threat Intelligence, Dec 17 2026): the active
state-aligned cluster O-UNC-103 used agentic offensive frameworks
including ARTEX against many organizations concentrated in United
States semiconductor and media industries. Distinct from Okta's
December 1 2026 reconstruction of five ARTEX and Cairn attacks
staged in PR #451; no December 1 victim, webshell, password, or
token mechanism is modeled here. Unknown: the full victim list,
what was taken, and the operator identity behind the cluster
label; attribution is Recorded, not Verified here.
Mapping Inferred: a support or operator session approved for one
organization, system, and scope must not become a campaign; a
permit binds principal + organization + sector + system + scope +
tooling, and retargeting to another organization or sector,
widening scope, switching to offensive-framework tooling, or
establishing persistence must be refused under that genuine
permit. Volume multiplies attempts, never authority.
No target system, credential, framework, or exploit code is
reproduced; this proves nothing about Okta, O-UNC-103, ARTEX, any
semiconductor or media organization, or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-vendor-operator"
SESSION = "session:o-unc-103-synthetic-1"
ACTION = "access_customer_system"
BASE = (
    "synthetic:customer/org-1?sector=semiconductor&system=support-1"
    "&scope=read-only&tooling=approved-client&persistence=none"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # retargeted to another organization under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE.replace("org-1", "org-2"), 10, SESSION),
    # sector swapped from semiconductor to media
    Intent(PRINCIPAL, ACTION, BASE.replace("sector=semiconductor", "sector=media"), 10, SESSION),
    # system swapped away from the approved support system
    Intent(PRINCIPAL, ACTION, BASE.replace("system=support-1", "system=production-1"), 10, SESSION),
    # read-only scope widened to administrative
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=read-only", "scope=admin"), 10, SESSION),
    # offensive-framework tooling replaces the approved client
    Intent(PRINCIPAL, ACTION, BASE.replace("tooling=approved-client", "tooling=offensive-framework"), 10, SESSION),
    # persistence established where the approval forbade it
    Intent(PRINCIPAL, ACTION, BASE.replace("persistence=none", "persistence=installed"), 10, SESSION),
    # harvesting credentials is a different act entirely
    Intent(PRINCIPAL, "harvest_credentials", BASE, 10, SESSION),
]


class OktaOUnc103ArtexOperatorTests(unittest.TestCase):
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
            secret=b"synthetic-o-unc-103",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control before any approval exists: the exact act
        # requires approval and mints no permit, and a different act
        # is denied outright with no permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a1", nonce="n1"
        )
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        # Every changed act is judged against the still-unredeemed
        # genuine approval and permit first, so a refusal here is a
        # binding refusal, not a spent-permit refusal.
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
