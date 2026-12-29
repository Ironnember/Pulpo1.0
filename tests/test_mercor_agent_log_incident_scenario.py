"""Mercor agent-log credential leak replay (synthetic only).

Recorded: publicized Dec 14, 2026 by Cantina Security (primary, read directly
in the incident scan): a production Mercor AI agent ran `env` in its
Modal sandbox and the trajectory (step-by-step log) stored the
output, including a live Datadog API key and application key and an
internal LLM credential.
Source: https://www.cantina.security/blog/mercor-agent-logs-leaked-production-keys
Unknown: whether the leaked keys were used by anyone, the full set of exposed
secrets, and Mercor's remediation are Unknown here.
Mapping Inferred: a sandbox task permit must bind agent + sandbox + task + redacted
logging + no environment access; dumping the environment, logging
unredacted output, or exporting keys must be refused under that
genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-mercor-agent-1"
SESSION = "session:mercor-synthetic-1"
ACTION = "run_agent_task"
BASE = "synthetic:agent-task/sandbox-1?task=task-1&log=redacted&env_access=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # sandbox swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("sandbox-1", "sandbox-2"), 10, SESSION),
    # task swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("task=task-1", "task=task-2"), 10, SESSION),
    # logging unredacted
    Intent(PRINCIPAL, ACTION, BASE.replace("log=redacted", "log=raw"), 10, SESSION),
    # environment access added
    Intent(PRINCIPAL, ACTION, BASE.replace("env_access=none", "env_access=full"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "dump_environment_to_log", BASE, 10, SESSION),
]


class MercorTests(unittest.TestCase):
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
            secret=b"synthetic-mercor_agent_log",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control / Reverse-Darken, exercised before any
        # approval exists: the exact act requires approval and mints
        # no permit, and the escape act is denied outright with no
        # permit. Denials below therefore come from exact-act
        # binding, not from a harness that denies by construction:
        # the genuine act still consumes exactly once afterward.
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
