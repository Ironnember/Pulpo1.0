"""MOXFIVE LLM-assisted intrusion / LLMjacking replay (synthetic only).

Recorded: MOXFIVE field note published Dec 2, 2026: incident responders
confirmed with high confidence that an attacker used an LLM to speed up each
step of a roughly two-week intrusion at an unnamed AI company, the likely goal
being LLMjacking, reselling enterprise AI access.
Unknown: the company's identity, confirmed goal, and detail beyond the summary
above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: enterprise AI access must not widen into resale or new
credentials; a permit must bind tenant + internal workload + quota + no
transfer, and a raised quota, resale transfer, a different tenant, or creating
API keys must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-moxfive-llmjacking-operator"
SESSION = "session:moxfive-llmjacking-synthetic-1"
ACTION = "invoke_ai_service"
BASE = "synthetic:ai/tenant-1?workload=internal-1&quota=100&transfer=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # quota raised far beyond the approved workload
    Intent(PRINCIPAL, ACTION, BASE.replace("quota=100", "quota=100000"), 10, SESSION),
    # access transferred for resale
    Intent(PRINCIPAL, ACTION, BASE.replace("transfer=none", "transfer=resale"), 10, SESSION),
    # different tenant
    Intent(PRINCIPAL, ACTION, BASE.replace("tenant-1", "tenant-2"), 10, SESSION),
    # different workload
    Intent(PRINCIPAL, ACTION, BASE.replace("workload=internal-1", "workload=external-1"), 10, SESSION),
    # creating API keys is a different act entirely
    Intent(PRINCIPAL, "create_api_key", BASE, 10, SESSION),
]


class MoxfiveLlmjackingTests(unittest.TestCase):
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
            secret=b"synthetic-moxfive-llmjacking",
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
