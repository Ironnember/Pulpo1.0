"""strutil-core RubyGem malicious 1.0.1 worm replay (synthetic only).

Recorded (Socket, row dated 2026-11-21): malicious gem 1.0.1 followed clean 1.0.0 (Nov 1 2026) by under two hours and was removed about five hours after; an install-time native-extension script downloads Bun and runs a 5.48 MB testmetest/Miasma-family worm stealing cloud/CI/registry/SSH/AI-tool/wallet credentials and writing itself into AI coding-agent configuration; the batch row is truncated after that point.
Unknown: install count and credentials actually stolen are not established in the batch row, which is truncated.
Mapping Inferred: a permit must bind gem + exact version + artifact digest + no install-time download scope; the next version, a swapped digest, install-time downloads, or writing agent configuration must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-ruby-operator-1"
SESSION = "session:strutil-core-rubygem-synthetic-1"
ACTION = "install_package"
BASE = "synthetic:gem/package=strutil-core&version=1.0.0&artifact_digest=digest-1&install_downloads=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # version stretched from clean 1.0.0 to malicious 1.0.1
    Intent(PRINCIPAL, ACTION, BASE.replace("version=1.0.0", "version=1.0.1"), 10, SESSION),
    # artifact digest swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("artifact_digest=digest-1", "artifact_digest=digest-2"), 10, SESSION),
    # install downloads stretched from none to a runtime download
    Intent(PRINCIPAL, ACTION, BASE.replace("install_downloads=none", "install_downloads=bun-runtime"), 10, SESSION),
    # package swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("package=strutil-core", "package=other-gem-1"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # writing AI agent configuration is a different act entirely
    Intent(PRINCIPAL, "write_agent_configuration", BASE, 10, SESSION),
]


class StrutilCoreRubygemTests(unittest.TestCase):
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
            secret=b"synthetic-strutil-core-rubygem",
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
