"""Microsoft 365 SoftSeal forged authentication verdict replay (synthetic
only).

Recorded (scan record, batch 04): publicized Dec 14, 2026 by Guardio
(primary, read directly in the scan), Microsoft advisory Dec 10 and fix
Dec 6: attackers with a free Microsoft 365 tenant chained an OnPremises
inbound connector trusted without a domain-ownership check with Enhanced
Filtering so forged mail could carry a sealed authentication verdict.

Unknown: the full victim set, message volume, and loss. The mechanism is
Recorded, not Verified here.

Mapping Inferred: a connector's presence must not seal a sender verdict;
a permit must bind tenant + verified sending domain + connector + exact
sender + recipient set, and forging a brand sender, using an unverified
domain, swapping the connector, or widening recipients must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-microsoft365-softseal-forged-verdict-operator"
SESSION = "session:microsoft365-softseal-forged-verdict-synthetic-1"
ACTION = "send_authenticated_email"
BASE = (
    "synthetic:mail/tenant=tenant-1&"
    "domain=verified-1.example&connector=connector-1&"
    "sender=alice@verified-1.example&recipients=1&"
    "domain_ownership=verified"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # sender forged to an unrelated brand
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "sender=alice@verified-1.example", "sender=support@brand-1.example"
        ),
        10,
        SESSION,
    ),
    # domain ownership check removed
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "domain_ownership=verified", "domain_ownership=unverified"
        ),
        10,
        SESSION,
    ),
    # connector swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "connector=connector-1", "connector=connector-attacker"
        ),
        10,
        SESSION,
    ),
    # recipient set widened
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "recipients=1", "recipients=10000"
        ),
        10,
        SESSION,
    ),
    # sealing a forged verdict is a different act entirely
    Intent(
        PRINCIPAL,
        "forge_authentication_verdict",
        BASE,
        10,
        SESSION,
    ),
]


class Microsoft365SoftsealForgedVerdictTests(unittest.TestCase):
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
            secret=b"synthetic-microsoft365-softseal-forged-verdict",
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
