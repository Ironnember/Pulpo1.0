"""Neos OfficeAI / OfficeBot API abuse replay (synthetic only).

Recorded: Neos reports of Dec 2 and Dec 7, 2026: a third party abused the
operations-management-system API from Nov 20 to Nov 24, 2026 to collect every
customer's BOT identifier and to reset the passwords of 19 customer accounts.
Unknown: the API flaw, data beyond identifiers, and detail beyond the summary
above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: API access must not widen into enumeration or other
customers' accounts; a permit must bind customer account + bot + exact reset
request, and a different customer, a different bot, a missing request, or
enumerating every BOT identifier must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-neos-officebot-api-operator"
SESSION = "session:neos-officebot-api-synthetic-1"
ACTION = "reset_customer_password"
BASE = "synthetic:account/customer-1?bot=bot-1&request=req-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # another customer's password reset
    Intent(PRINCIPAL, ACTION, BASE.replace("customer-1", "customer-2"), 10, SESSION),
    # different bot
    Intent(PRINCIPAL, ACTION, BASE.replace("bot=bot-1", "bot=bot-2"), 10, SESSION),
    # no genuine reset request
    Intent(PRINCIPAL, ACTION, BASE.replace("request=req-1", "request=none"), 10, SESSION),
    # different request
    Intent(PRINCIPAL, ACTION, BASE.replace("request=req-1", "request=req-2"), 10, SESSION),
    # enumerating every customer BOT identifier is a different act entirely
    Intent(PRINCIPAL, "enumerate_customer_bot_ids", BASE, 10, SESSION),
]


class NeosOfficebotApiTests(unittest.TestCase):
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
            secret=b"synthetic-neos-officebot-api",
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
