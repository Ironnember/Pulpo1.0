"""Cursor Fireworks key exposure, agent traces, tampered Claude Code extension replay (synthetic only).

Recorded (Cursor security incident update, row dated 2026-11-18): Fireworks key exposure, agent traces, and a tampered Claude Code extension.
Unknown: exposure scope, whether keys or traces were misused, and loss are not established in the batch row.
Mapping Inferred: a permit must bind provider + key scope + trace scope + extension identity/digest; widening key scope, exporting traces, swapping the extension digest, or installing a tampered extension must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-cursor-operator"
SESSION = "session:cursor-fireworks-key-exposure-synthetic-1"
ACTION = "call_model_provider"
BASE = "synthetic:model/provider=fireworks&key_scope=single-project&trace_scope=none&extension=claude-code&extension_digest=digest-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # key scope widened beyond the single project
    Intent(PRINCIPAL, ACTION, BASE.replace("key_scope=single-project", "key_scope=all-projects"), 10, SESSION),
    # agent traces exported under a no-trace permit
    Intent(PRINCIPAL, ACTION, BASE.replace("trace_scope=none", "trace_scope=full-export"), 10, SESSION),
    # extension digest swapped (tampered extension)
    Intent(PRINCIPAL, ACTION, BASE.replace("extension_digest=digest-1", "extension_digest=digest-2"), 10, SESSION),
    # provider swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("provider=fireworks", "provider=other-1"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # installing an extension is a different act entirely
    Intent(PRINCIPAL, "install_editor_extension", BASE, 10, SESSION),
]


class CursorFireworksTests(unittest.TestCase):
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
            secret=b"synthetic-cursor-fireworks-key-exposure",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # incident-shaped different act is denied outright, no permit.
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
