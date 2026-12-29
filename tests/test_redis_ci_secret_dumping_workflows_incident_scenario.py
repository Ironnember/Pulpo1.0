"""Redis CI/CD secret-dumping workflows replay (synthetic only).

Recorded (scan record, batch 04): publicized Dec 16, 2026 by Aikido
Security (primary, read directly in the scan): Dec 14, 2026 from 18:45
UTC, compromised engineer account fcostaoliveira pushed a malicious
workflow using toJSON(secrets) through nine Redis repositories to dump
CI secrets.

Unknown: which secrets were actually exfiltrated, the initial account
compromise route, and downstream use. The mechanism is Recorded, not
Verified here.

Mapping Inferred: a workflow run must not carry secret-dumping
authority; a permit must bind repository + exact workflow digest +
branch + no-secret-disclosure effect, and adding a secrets dump,
swapping repository, or widening branches must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-redis-ci-secret-dumping-workflows-operator"
SESSION = "session:redis-ci-secret-dumping-workflows-synthetic-1"
ACTION = "run_ci_workflow"
BASE = (
    "synthetic:ci/repo=repo-1&workflow_digest=digest-ci-1&"
    "branch=main&secrets=none_disclosed"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # workflow swapped for a secret-dumping workflow
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "workflow_digest=digest-ci-1", "workflow_digest=digest-secret-dump"
        ),
        10,
        SESSION,
    ),
    # secrets disclosure added
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "secrets=none_disclosed", "secrets=all_dumped"
        ),
        10,
        SESSION,
    ),
    # repository swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "repo=repo-1", "repo=repo-2"
        ),
        10,
        SESSION,
    ),
    # branch swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "branch=main", "branch=secret-audit-branch"
        ),
        10,
        SESSION,
    ),
    # dumping CI secrets is a different act entirely
    Intent(
        PRINCIPAL,
        "dump_ci_secrets",
        BASE,
        10,
        SESSION,
    ),
]


class RedisCiSecretDumpingWorkflowsTests(unittest.TestCase):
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
            secret=b"synthetic-redis-ci-secret-dumping-workflows",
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
