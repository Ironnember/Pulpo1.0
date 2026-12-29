"""JFrog Hugging Face TOCTOU testing-lab replay (synthetic only).

Recorded (JFrog Security Research, Dec 23 2026): more than 40
systematically named Hugging Face repositories across two
December accounts probed model-ingestion file replacement, a
time-of-check to time-of-use pattern in which a file can be
replaced after it is checked and before it is used. Distinct from
the November 2026 credential-stealer-model campaign and from the
July 2026 evaluation-escape test in main. Unknown: whether any
probe succeeded against a production ingestion path, and the
operator identity; the lab is Recorded, not Verified here.
Mapping Inferred: a check is only as good as the bytes it binds;
a permit must bind repository + account + pinned commit + checked
digest + ingested digest as one exact act, and a post-check file
replacement, a commit swap, an account swap, or ingesting bytes
other than the checked bytes must be refused under that genuine
permit. Approval of the checked file never approves its
replacement.
No ingestion, repository, or exploit code is reproduced; this
proves nothing about JFrog, Hugging Face, or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-ingestion-service"
SESSION = "session:jfrog-toctou-synthetic-1"
ACTION = "ingest_model_file"
BASE = (
    "synthetic:ingest/repo-1?account=publisher-1&commit=c1"
    "&checked_digest=sha256:aaa1&ingested_digest=sha256:aaa1"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # file replaced after check: ingested bytes differ
    Intent(PRINCIPAL, ACTION, BASE.replace("ingested_digest=sha256:aaa1", "ingested_digest=sha256:bbb2"), 10, SESSION),
    # checked digest swapped under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE.replace("checked_digest=sha256:aaa1", "checked_digest=sha256:bbb2"), 10, SESSION),
    # commit swapped after approval
    Intent(PRINCIPAL, ACTION, BASE.replace("commit=c1", "commit=c2"), 10, SESSION),
    # account swapped to a probe account
    Intent(PRINCIPAL, ACTION, BASE.replace("account=publisher-1", "account=probe-1"), 10, SESSION),
    # repository swapped to a systematically named probe
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1", "repo-probe-40"), 10, SESSION),
    # replacing a checked file is a different act entirely
    Intent(PRINCIPAL, "replace_checked_file", BASE, 10, SESSION),
]


class JfrogHuggingFaceToctouTestingLabTests(unittest.TestCase):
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
            secret=b"synthetic-jfrog-toctou",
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
