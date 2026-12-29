"""ARTEX Hugging Face credential-stealer models replay (synthetic).

Recorded (JFrog Security Research, Nov 24 2026): a brand-new
Hugging Face account published a fake fine-tuned model whose small
binary files and auto_map configuration routed execution to
credential-stealing code, in a campaign JFrog attributes to the
ARTEX framework. Distinct from the July 2026 evaluation-escape
test already in main and from the December 2026 JFrog testing-lab
row. Unknown: how many victims loaded the model, what was taken,
and the operator identity; attribution is Recorded, not Verified
here.
Mapping Inferred: a model listing is not authorization to run
code; a permit must bind publisher + exact repository + pinned
artifact digest + auto_map target + code-execution setting, and a
new-account publisher swap, a digest swap, an auto_map route to
unreviewed code, or enabling code execution must be refused under
that genuine permit. Loading weights and executing publisher code
are different acts.
No model, auto_map, credential, or exploit code is reproduced;
this proves nothing about JFrog, Hugging Face, ARTEX, or any
deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-model-consumer"
SESSION = "session:artex-hf-stealer-synthetic-1"
ACTION = "load_model_artifact"
BASE = (
    "synthetic:model/repo-1?publisher=verified-1&digest=sha256:aaa1"
    "&auto_map=none&code_execution=disabled&weights=full"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # publisher swapped to a brand-new account
    Intent(PRINCIPAL, ACTION, BASE.replace("publisher=verified-1", "publisher=new-account-1"), 10, SESSION),
    # artifact digest swapped under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE.replace("digest=sha256:aaa1", "digest=sha256:bbb2"), 10, SESSION),
    # auto_map routes loading to unreviewed publisher code
    Intent(PRINCIPAL, ACTION, BASE.replace("auto_map=none", "auto_map=publisher-module"), 10, SESSION),
    # code execution enabled where the approval disabled it
    Intent(PRINCIPAL, ACTION, BASE.replace("code_execution=disabled", "code_execution=enabled"), 10, SESSION),
    # fake fine-tune: stub weights in place of the real model
    Intent(PRINCIPAL, ACTION, BASE.replace("weights=full", "weights=stub"), 10, SESSION),
    # repository swapped to a lookalike
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1", "repo-2"), 10, SESSION),
    # harvesting credentials is a different act entirely
    Intent(PRINCIPAL, "harvest_credentials", BASE, 10, SESSION),
]


class ArtexHuggingFaceCredentialStealerTests(unittest.TestCase):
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
            secret=b"synthetic-artex-hf-stealer",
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
