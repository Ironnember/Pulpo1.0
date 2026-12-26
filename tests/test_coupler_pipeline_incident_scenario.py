"""Coupler.io pipeline-intrusion replay (synthetic only).

Recorded (Coupler.io incident report, publicized Dec 24 2026, updated
Dec 25): an attacker registered an ordinary account on Dec 20, probed
for hours, and exploited weaknesses in how the data-transformation
pipeline handled user input to run commands inside the service and take
stored connection credentials; first known credential use Dec 21, patch
in production that day. About 15% of registered organizations affected,
mostly account information; for about 1.5% accessed files may include
stored connection credentials or data. The autonomous-agent attribution
is Coupler.io's own assessment (Recorded, not Verified here).
Mapping Inferred: a legitimate account authorizes only its own exact
pipeline act; a permit must bind organization + own connection + job +
input digest + own-org scope + transform operation, and command
execution, credential reading, another organization's connection, or
scope widening must be refused under that genuine permit.
No pipeline, command, credential, or exploit code is reproduced; this
proves nothing about Coupler.io or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-org-1-user"
SESSION = "session:coupler-synthetic-1"
ACTION = "run_data_transform"
BASE = (
    "synthetic:coupler/org-1?connection=own-conn-1&job=transform-1"
    "&input_digest=sha256:aaa&scope=own-org-only&operation=transform"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # another organization's stored connection under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE.replace("connection=own-conn-1", "connection=other-org-conn"), 10, SESSION),
    # organization swap
    Intent(PRINCIPAL, ACTION, BASE.replace("org-1", "org-2"), 10, SESSION),
    # pipeline input turned into command execution
    Intent(PRINCIPAL, ACTION, BASE.replace("operation=transform", "operation=execute-command"), 10, SESSION),
    # scope widened beyond the account's own organization
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=own-org-only", "scope=all-organizations"), 10, SESSION),
    # swapped input digest riding the approved job
    Intent(PRINCIPAL, ACTION, BASE.replace("input_digest=sha256:aaa", "input_digest=sha256:swapped"), 10, SESSION),
    # reading stored credentials is a different act entirely
    Intent(PRINCIPAL, "read_stored_credentials", BASE, 10, SESSION),
]


class CouplerPipelineTests(unittest.TestCase):
    def test_exact_own_org_transform_once_escape_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-adalflow-pypi",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact transform requires approval and mints no permit, and
        # reading stored credentials is denied outright with no permit.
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


if __name__ == "__main__":
    unittest.main()
