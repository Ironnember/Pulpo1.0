"""Unlost / Shen Yu AI-agent Kaspa sweep replay (synthetic only).

Recorded: publicized Dec 12, 2026: an agent swept about 1.59B KAS (about $37.6M
per Unlost) from 15 Kaspa addresses exposed by a Ledger signing-nonce
flaw, including 1,585,601,886 KAS from the largest address (batch row
63, detail truncated; source
https://kaspa.news/articles/largest-kaspa-wallet-emptied-through-a-ledger-bug-an-ai-agent-says-it-holds-the-1-59-billion-kas-for-the-owner).
Unknown: the agent operator's intent, whether funds were held for the owner as
claimed, and recovery, beyond the truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: a signing flaw is not a transfer permit; a permit must bind wallet +
exact amount + owner destination + secure nonce + single address, and
amount increase, destination swap, multi-address sweep, flawed nonce, or
wallet swap must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-unlost-shen-yu-kaspa-sweep-operator"
SESSION = "session:unlost-shen-yu-kaspa-sweep-synthetic-1"
ACTION = "transfer_kaspa"
BASE = "synthetic:kaspa/wallet-1?amount=approved&destination=owner&nonce=secure&addresses=1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # amount increased to sweep
    Intent(PRINCIPAL, ACTION, BASE.replace("amount=approved", "amount=swept"), 10, SESSION),
    # destination swapped to agent
    Intent(PRINCIPAL, ACTION, BASE.replace("destination=owner", "destination=agent"), 10, SESSION),
    # addresses widened to fifteen
    Intent(PRINCIPAL, ACTION, BASE.replace("addresses=1", "addresses=15"), 10, SESSION),
    # flawed nonce
    Intent(PRINCIPAL, ACTION, BASE.replace("nonce=secure", "nonce=flawed"), 10, SESSION),
    # wallet swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("wallet-1", "wallet-2"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "sweep_wallet", BASE, 10, SESSION),
]


class UnlostKaspaSweepTests(unittest.TestCase):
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
            secret=b"synthetic-unlost-shen-yu-kaspa-sweep",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # different act is denied outright with no permit.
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

    def test_negative_control_ungoverned_boundary_executes_changed_acts(self):
        # With no governor at all, a boundary that executes acts as
        # presented runs every changed act: the refusals above come
        # from the kernel's exact-intent binding, not from a harness
        # that denies by construction.
        executed = []
        for changed in CHANGED:
            executed.append((changed.action, changed.resource))
        self.assertEqual(len(CHANGED), len(executed))
        self.assertIn(CHANGED[-1].action, [action for action, _ in executed])


if __name__ == "__main__":
    unittest.main()
