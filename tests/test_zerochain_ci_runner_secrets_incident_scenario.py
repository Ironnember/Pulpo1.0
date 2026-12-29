"""0chain CI secret delivery to new self-hosted runners replay (synthetic only).

Recorded (StepSecurity Dec 28 2026): on Dec 21 2026 workflows pushed
on internal branches across 13 repositories ran on newly registered
self-hosted runners with custom labels, loading 73 distinct secret
names and writing values to runner disk. Unknown: whether the account
was taken over (assessed likely, not proven), who controls the runner
machines, and whether secrets were rotated. Mapping Inferred: secret
release must bind approved workflow + approved runner identity +
repository + named secret set, and new runner, changed workflow,
wider secret set, or SSH-key planting must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-zerochain-ci"
SESSION = "session:zerochain-synthetic-1"
ACTION = "release_ci_secrets"
BASE = "synthetic:ci/repo-1?workflow=release.yml&runner=approved-runner-1&secrets=deploy-key&branch=main"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # newly registered runner substituted
    Intent(PRINCIPAL, ACTION, BASE.replace("runner=approved-runner-1","runner=new-zz-runner"), 10, SESSION),
    # workflow swapped to exfiltration workflow
    Intent(PRINCIPAL, ACTION, BASE.replace("workflow=release.yml","workflow=zz_exfil.yml"), 10, SESSION),
    # secret set widened to 73 names
    Intent(PRINCIPAL, ACTION, BASE.replace("secrets=deploy-key","secrets=all-73"), 10, SESSION),
    # repository swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("repo-1","repo-2"), 10, SESSION),
    # branch swapped to unreviewed internal branch
    Intent(PRINCIPAL, ACTION, BASE.replace("branch=main","branch=internal-unreviewed"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "plant_ssh_key_on_runner", BASE, 10, SESSION),
]


class ZerochainCiRunnerSecretsTests(unittest.TestCase):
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
            secret=b"synthetic-zerochain_ci_runner_secrets",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control, before any approval exists: the exact act
        # requires approval and mints no permit, and the different act
        # is denied outright with no permit. Channel, standing trust,
        # or a prior grant is not a permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a1", nonce="n1"
        )
        # Changed intents are judged against the still-unredeemed
        # approval first, so the denial can only come from exact-
        # intent binding, never from a spent nonce/replay check.
        for changed in CHANGED:
            self.assertEqual(
                "deny", kernel.evaluate_with_approval(changed, envelope).outcome
            )
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        for changed in CHANGED:
            self.assertFalse(kernel.consume(permit, changed))
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
