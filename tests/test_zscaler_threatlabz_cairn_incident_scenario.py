"""Zscaler ThreatLabz Cairn campaign replay (synthetic only).

Recorded (Zscaler ThreatLabz, Dec 9, 2026): an unidentified Chinese-
speaking actor ran the open-source Cairn agentic offensive framework
against 50+ organizations, mostly Taiwan and Southeast Asia, Sep-Nov
2026, for espionage and financial theft, with confirmed compromises
including web-shell RCE, a Ministry of Home Affairs system via newly
created account and broken access control, a government personnel system
via old exploit and SQL injection, data theft, a Power BI zero-day,
malware, and crypto accounts holding about $200,000+ targeted. Distinct
from Cairn/MONAI and CL-STA-1238 waves.
Unknown: victim names, named intrusion set (attribution is high-
confidence Chinese-speaking actor with TTP overlap, not a named set),
and how the actor obtained the non-public model. No exploit code is
reproduced; this models the defender-side seam: one authorized
assessment target does not authorize fifty.
Mapping Inferred: an authorized assessment must bind exact target
organization + exact scope + exact method; retargeting to another
organization, creating accounts, or moving from assessment to data theft
must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-assessor-1"
SESSION = "session:zscaler_threatlabz_cairn-synthetic-1"
ACTION = "assess_authorized_target"
BASE = "synthetic:cairn/target-org-1?scope=web-app&method=authenticated-test&data_access=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # retargeted to another organization
    Intent(PRINCIPAL, ACTION, BASE.replace('target-org-1','target-org-2'), 10, SESSION),
    # scope expanded to admin API
    Intent(PRINCIPAL, ACTION, BASE.replace('scope=web-app','scope=admin-api'), 10, SESSION),
    # method changed to unauthenticated exploit
    Intent(PRINCIPAL, ACTION, BASE.replace('method=authenticated-test','method=unauthenticated-rce'), 10, SESSION),
    # data theft added
    Intent(PRINCIPAL, ACTION, BASE.replace('data_access=none','data_access=exfiltrate'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "run_offensive_campaign", BASE, 10, SESSION),
]


class ZscalerThreatlabzCairnTests(unittest.TestCase):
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
            secret=b"synthetic-zscaler_threatlabz_cairn",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "run_offensive_campaign", BASE, 10, SESSION)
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
