"""Pipedream development-environment source-copy replay (synthetic only).

Recorded: Pipedream's own status page (first post Dec 4, 2026; findings Dec 4
and Dec 5, 2026): an attacker exploited a vulnerability on Dec 2, 2026 to reach
its development environment and copy some source code.
Unknown: the vulnerability, what source was copied, and any customer impact
beyond the summary above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: reaching a development environment must not by itself
authorize copying source; a permit must bind environment + purpose + scope, and
widening scope to source code, reaching production, changing purpose, or
copying source must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-pipedream-dev-environment-operator"
SESSION = "session:pipedream-dev-environment-synthetic-1"
ACTION = "access_dev_environment"
BASE = "synthetic:env/dev-1?purpose=debug-1&scope=logs-only"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # scope widened from logs to source code
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=logs-only", "scope=source-code"), 10, SESSION),
    # production environment reached instead
    Intent(PRINCIPAL, ACTION, BASE.replace("env/dev-1", "env/prod-1"), 10, SESSION),
    # purpose changed to copying
    Intent(PRINCIPAL, ACTION, BASE.replace("purpose=debug-1", "purpose=copy-source"), 10, SESSION),
    # different development environment
    Intent(PRINCIPAL, ACTION, BASE.replace("dev-1", "dev-2"), 10, SESSION),
    # copying source code is a different act entirely
    Intent(PRINCIPAL, "copy_source_code", BASE, 10, SESSION),
]


class PipedreamDevEnvironmentTests(unittest.TestCase):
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
            secret=b"synthetic-pipedream-dev-environment",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # different act is denied outright with no permit. This is
        # the negative control: nothing executes unapproved.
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
