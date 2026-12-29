"""DEUTZ SerDia update channel / ZZStealer replay (synthetic only).

Recorded (scan record, batch 04): Microsoft Threat Intelligence analysis
publicized Dec 14, 2026 and Blackpoint Cyber primary analysis (read
directly in the scan), with DEUTZ statements Dec 3/7: the hosting
service for the legitimate DeutzUpdateTool updater was abused in a
supply-chain credential-theft campaign.

Unknown: the exact compromise point in the hosting chain, affected
installs, and credential loss. The mechanism is Recorded, not Verified
here.

Mapping Inferred: a trusted update channel must not deliver an unbound
payload; a permit must bind product + exact package digest + signing
identity + update host + target machine, and swapping the payload, host,
signer, or target must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-deutz-serdia-update-channel-zzstealer-operator"
SESSION = "session:deutz-serdia-update-channel-zzstealer-synthetic-1"
ACTION = "install_signed_update"
BASE = (
    "synthetic:update/product=diagnostic-tool-1&"
    "package_digest=digest-good-1&signer=vendor-1&"
    "host=update-host-1&target=machine-1"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # payload swapped for a stealer package
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "package_digest=digest-good-1", "package_digest=digest-stealer-1"
        ),
        10,
        SESSION,
    ),
    # update host swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "host=update-host-1", "host=host-attacker"
        ),
        10,
        SESSION,
    ),
    # signer swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "signer=vendor-1", "signer=signer-unknown"
        ),
        10,
        SESSION,
    ),
    # target machine swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "target=machine-1", "target=machine-2"
        ),
        10,
        SESSION,
    ),
    # harvesting credentials from the updated machine is a different act entirely
    Intent(
        PRINCIPAL,
        "harvest_credentials",
        BASE,
        10,
        SESSION,
    ),
]


class DeutzSerdiaUpdateChannelZzstealerTests(unittest.TestCase):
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
            secret=b"synthetic-deutz-serdia-update-channel-zzstealer",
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
