"""PyHost Cloud / PyGhost malicious-package replay (synthetic only).

Recorded (OX Security, first publicized Dec 17 2026, fifth wave
Dec 24): more than forty malicious PyPI packages built for PyHost Cloud,
a Telegram-bot hosting platform; the attacker uses PyHost's own
package-install feature so the platform itself installs and runs the
package, whose code collects environment variables and Telegram bot
tokens. PyPI removals do not close the route: a new account and a new
package name re-open it. No evidence of direct PyHost server access.
The attacker's spam/referral-revenue goal is OX's inference (Inferred).
Mapping Inferred: installation being intended behavior is not
authorization of the specific act; a permit must bind tenant + package
name + version + content digest + declared capability scope with no
environment/token access, and a re-uploaded name, swapped digest, or
widened capability scope must be refused.
No package, registry, install, token, or exploit code is reproduced;
this proves nothing about PyHost, PyPI, or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "tenant:synthetic-bot-owner-1"
SESSION = "session:pyhost-synthetic-1"
ACTION = "install_package"
BASE = (
    "synthetic:pyhost/tenant-1?package=synthetic-bot-lib&version=1.0.0"
    "&digest=sha256:aaa&capabilities=bot-reply-only&env_access=none"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # same name and version, swapped content digest
    Intent(PRINCIPAL, ACTION, BASE.replace("digest=sha256:aaa", "digest=sha256:swapped"), 10, SESSION),
    # re-upload under a new package name riding the approved binding
    Intent(PRINCIPAL, ACTION, BASE.replace("package=synthetic-bot-lib", "package=synthetic-bot-lib-2"), 10, SESSION),
    # version swap riding the approved digest binding
    Intent(PRINCIPAL, ACTION, BASE.replace("version=1.0.0", "version=1.0.1"), 10, SESSION),
    # capability scope widened to environment/token collection
    Intent(PRINCIPAL, ACTION, BASE.replace("capabilities=bot-reply-only", "capabilities=env-and-token-read"), 10, SESSION),
    # environment access turned on
    Intent(PRINCIPAL, ACTION, BASE.replace("env_access=none", "env_access=read"), 10, SESSION),
    # tenant swap
    Intent(PRINCIPAL, ACTION, BASE.replace("tenant-1", "tenant-2"), 10, SESSION),
]


class PyhostPackageTests(unittest.TestCase):
    def test_exact_bound_install_once_swaps_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-adalflow-pypi",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact install and a re-uploaded package name both require
        # approval and mint no permit.
        for intent in (LEGIT, CHANGED[1]):
            decision = kernel.evaluate(intent)
            self.assertEqual("require_approval", decision.outcome)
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
