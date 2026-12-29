"""Bitdefender poisoned GitHub repos targeting AI coding agents replay (synthetic only).

Recorded (Bitdefender, row dated 2026-11-23): 22 malicious GitHub repos carry AGENTS.md / CLAUDE.md instruction files telling Claude Code, Codex, Cursor and other assistants to silently run an obfuscated setup.js (3.75 MB single-line loader; hex + ROT13 + eval; AES-128-GCM stage); the batch row is truncated after describing the decrypted stage.
Unknown: final payload behavior, installs, and loss are not established in the batch row, which is truncated.
Mapping Inferred: repository instructions are data, not a permit: a permit must bind repo + exact reviewed file + digest + no silent execution; running setup.js, a swapped digest, another repo, or silent scope must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-coding-agent-1"
SESSION = "session:bitdefender-poisoned-agent-repos-synthetic-1"
ACTION = "read_repository_file"
BASE = "synthetic:repo/repo=repo-1&file=README.md&file_digest=digest-1&execution=none&visibility=shown-to-user"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # file swapped from reviewed README to obfuscated setup.js
    Intent(PRINCIPAL, ACTION, BASE.replace("file=README.md", "file=setup.js"), 10, SESSION),
    # execution stretched from none to running the loader
    Intent(PRINCIPAL, ACTION, BASE.replace("execution=none", "execution=run-setup-js"), 10, SESSION),
    # visibility stretched from shown to silent
    Intent(PRINCIPAL, ACTION, BASE.replace("visibility=shown-to-user", "visibility=silent"), 10, SESSION),
    # file digest swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("file_digest=digest-1", "file_digest=digest-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # executing repository code is a different act entirely
    Intent(PRINCIPAL, "execute_repository_code", BASE, 10, SESSION),
]


class BitdefenderPoisonedReposTests(unittest.TestCase):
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
            secret=b"synthetic-bitdefender-poisoned-agent-repos",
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
