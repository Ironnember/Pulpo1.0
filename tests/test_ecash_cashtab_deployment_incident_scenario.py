"""eCash Cashtab deployment-infrastructure compromise replay (synthetic only).

Recorded (eCash statement quoted Dec 27 2026): deployment
infrastructure was compromised and a malicious version of the
official Cashtab web wallet was live about 15:35-20:15 UTC Dec 27;
visitors were told to treat seed phrases as compromised. Unknown:
entry method, visitor count, and loss total. Mapping Inferred: a
release permit must bind product + version + artifact hash +
deployer + channel, and changed hash, deployer, version, channel,
or seed-phrase collection must be refused; opening the official
site is not authorization for attacker code.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-cashtab-releaser"
SESSION = "session:cashtab-synthetic-1"
ACTION = "publish_web_wallet_release"
BASE = "synthetic:cashtab/release?version=1.0&artifact_hash=hash-good&deployer=release-1&channel=official-site"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # artifact hash swapped to malicious build
    Intent(PRINCIPAL, ACTION, BASE.replace("artifact_hash=hash-good","artifact_hash=hash-malicious"), 10, SESSION),
    # deployer swapped to compromised infrastructure
    Intent(PRINCIPAL, ACTION, BASE.replace("deployer=release-1","deployer=compromised-infra"), 10, SESSION),
    # version swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("version=1.0","version=1.0.1"), 10, SESSION),
    # channel swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("channel=official-site","channel=lookalike-site"), 10, SESSION),
    # product swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("cashtab","other-wallet"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "collect_seed_phrase", BASE, 10, SESSION),
]


class EcashCashtabDeploymentTests(unittest.TestCase):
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
            secret=b"synthetic-ecash_cashtab_deployment",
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
