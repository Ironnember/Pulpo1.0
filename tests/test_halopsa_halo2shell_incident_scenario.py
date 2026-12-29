"""HaloPSA Halo2Shell active exploitation replay (synthetic only).

Recorded (Huntress Dec 28 2026): active exploitation from 08:47 UTC
Dec 28, one organization impacted, 223 exploit requests from three
IPs, contained before escalation; the chain used an anonymous ticket
POST with a Slack-import flag bypassing the anonymous gate, caller-
supplied SQL lookup running attacker SQL, minting an administrator
API key, and staging toward SYSTEM. Mapping Inferred: ticket import
must bind tenant + authenticated user + import source + fixed lookup,
and anonymous, flag-bypass, caller-SQL, key-minting, or password-
reset changes must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-halopsa-operator"
SESSION = "session:halopsa-synthetic-1"
ACTION = "import_support_ticket"
BASE = "synthetic:tickets/tenant-1?auth=authenticated&import_source=slack&lookup=fixed&user=operator-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # authenticated becomes anonymous
    Intent(PRINCIPAL, ACTION, BASE.replace("auth=authenticated","auth=anonymous"), 10, SESSION),
    # fixed lookup becomes caller-supplied SQL
    Intent(PRINCIPAL, ACTION, BASE.replace("lookup=fixed","lookup=caller-sql"), 10, SESSION),
    # tenant swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("tenant-1","tenant-2"), 10, SESSION),
    # user swapped to administrator
    Intent(PRINCIPAL, ACTION, BASE.replace("user=operator-1","user=admin-1"), 10, SESSION),
    # import source swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("import_source=slack","import_source=unverified"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "mint_admin_api_key", BASE, 10, SESSION),
]


class HaloPsaHalo2ShellTests(unittest.TestCase):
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
            secret=b"synthetic-halopsa_halo2shell",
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
