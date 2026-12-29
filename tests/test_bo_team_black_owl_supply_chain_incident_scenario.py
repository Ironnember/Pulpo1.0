"""BO Team / Black Owl supply-chain near-miss replay (synthetic only).

Recorded: Kaspersky ICS CERT report (publicized Nov 5, 2026): a months-long
compromise, detected June 2025, of an unnamed Russian software developer's
infrastructure by the BO Team APT group, a supply-chain near-miss.
Unknown: the developer's identity, whether any shipped product was poisoned,
and detail beyond the summary above. No mechanism beyond the recorded summary
is
established here; it is Recorded, not Verified.
Mapping Inferred: a build pipeline must not by itself authorize a release
artifact; a permit must bind product + exact source commit + builder + required
signing, and substituted source, a different builder, dropped signing, or
injecting build code must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-bo-team-black-owl-supply-chain-operator"
SESSION = "session:bo-team-black-owl-supply-chain-synthetic-1"
ACTION = "build_release_artifact"
BASE = "synthetic:artifact/product-1?source_commit=aaa111&builder=builder-1&signing=required"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # source substituted in the build
    Intent(PRINCIPAL, ACTION, BASE.replace("source_commit=aaa111", "source_commit=attacker999"), 10, SESSION),
    # different builder
    Intent(PRINCIPAL, ACTION, BASE.replace("builder=builder-1", "builder=attacker-1"), 10, SESSION),
    # signing dropped
    Intent(PRINCIPAL, ACTION, BASE.replace("signing=required", "signing=none"), 10, SESSION),
    # different product
    Intent(PRINCIPAL, ACTION, BASE.replace("product-1", "product-2"), 10, SESSION),
    # injecting code into the build is a different act entirely
    Intent(PRINCIPAL, "inject_build_code", BASE, 10, SESSION),
]


class BoTeamBlackOwlSupplyChainTests(unittest.TestCase):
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
            secret=b"synthetic-bo-team-black-owl-supply-chain",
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
