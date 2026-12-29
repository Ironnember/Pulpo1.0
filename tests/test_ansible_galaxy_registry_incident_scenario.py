"""Ansible Galaxy registry compromise replay (synthetic only).

Recorded (Lava Security Dec 28 2026; Ansible Community confirmed a
Galaxy incident): a critical zero-day compromised Galaxy production
infrastructure on Dec 7 2026, Galaxy went offline, and credentials
were rotated per convergent reporting. Unknown: technical details,
whether any collection was tampered with, and AI-tool use (speed-
based possibility only, Inferred by the source). Mapping Inferred:
publishing must bind namespace + collection + version + artifact
hash + publisher, and hash, publisher, version, or namespace changes
must be refused; a version pin alone does not bind bytes.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-galaxy-publisher"
SESSION = "session:galaxy-synthetic-1"
ACTION = "publish_collection_release"
BASE = "synthetic:galaxy/namespace-1?collection=coll-1&version=1.0.0&artifact_hash=hash-good&publisher=publisher-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # artifact hash swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("artifact_hash=hash-good","artifact_hash=hash-tampered"), 10, SESSION),
    # publisher swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("publisher=publisher-1","publisher=attacker-1"), 10, SESSION),
    # version swapped under the same pin
    Intent(PRINCIPAL, ACTION, BASE.replace("version=1.0.0","version=1.0.1"), 10, SESSION),
    # namespace swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("namespace-1","namespace-2"), 10, SESSION),
    # collection swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("collection=coll-1","collection=coll-2"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "modify_registry_production_infrastructure", BASE, 10, SESSION),
]


class AnsibleGalaxyRegistryTests(unittest.TestCase):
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
            secret=b"synthetic-ansible_galaxy_registry",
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
