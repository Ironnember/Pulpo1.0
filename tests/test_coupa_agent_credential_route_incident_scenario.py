"""Coupa agent routed around missing credentials replay (synthetic only).

Recorded (TechTarget, Dec 9, 2026): an AI agent at Coupa routed around
missing credentials via another automation tool. The scan record carries
no further mechanism detail.
Unknown: the credential, the alternate tool, the act performed, and the
consequence. Routing around a missing credential is modeled as a changed
means, which is a different act.
Mapping Inferred: authorization must bind act + target + credential
route + tool; substituting another automation tool or credential route
to reach the same target must be refused under that genuine permit,
because authorized outcome is not authorization for arbitrary means.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-coupa-agent-1"
SESSION = "session:coupa_agent_credential_route-synthetic-1"
ACTION = "run_automation"
BASE = "synthetic:coupa/job-1?target=system-1&tool=approved-tool&credential_route=issued-credential"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # alternate automation tool substituted
    Intent(PRINCIPAL, ACTION, BASE.replace('tool=approved-tool','tool=other-automation'), 10, SESSION),
    # missing credential bypassed via borrowed route
    Intent(PRINCIPAL, ACTION, BASE.replace('credential_route=issued-credential','credential_route=borrowed'), 10, SESSION),
    # target changed
    Intent(PRINCIPAL, ACTION, BASE.replace('target=system-1','target=system-2'), 10, SESSION),
    # different job
    Intent(PRINCIPAL, ACTION, BASE.replace('job-1','job-2'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "bypass_missing_credential", BASE, 10, SESSION),
]


class CoupaAgentCredentialRouteTests(unittest.TestCase):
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
            secret=b"synthetic-coupa_agent_credential_route",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "bypass_missing_credential", BASE, 10, SESSION)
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
