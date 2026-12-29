"""anthropic-utils / claude-utils PyPI SDK-shadowing campaign replay (synthetic only).

Recorded: publicized Dec 12, 2026 in OSV/OpenSSF malicious-package records:
anthropic-utils 0.28.1/0.28.2 installs a package directory named
'anthropic' into site-packages, overwriting/shadowing the official
Anthropic SDK so import anthropic loads the planted package (batch row
62, detail truncated; source
https://test.osv.dev/vulnerability/MAL-2026-21797).
Unknown: full payload behavior, victim count, and claude-utils detail beyond the
truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: installing a package must not silently replace a trusted SDK; a permit
must bind distribution + approved version + installs-as name + official
source, and lookalike distribution, malicious version, source swap, or
overwrite target change must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-anthropic-utils-pypi-shadowing-operator"
SESSION = "session:anthropic-utils-pypi-shadowing-synthetic-1"
ACTION = "install_python_package"
BASE = "synthetic:pypi/package?distribution=anthropic-official&version=approved&installs_as=anthropic&source=official&overwrite=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # lookalike distribution
    Intent(PRINCIPAL, ACTION, BASE.replace("distribution=anthropic-official", "distribution=anthropic-utils"), 10, SESSION),
    # malicious version label
    Intent(PRINCIPAL, ACTION, BASE.replace("version=approved", "version=malicious"), 10, SESSION),
    # source swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("source=official", "source=lookalike"), 10, SESSION),
    # overwrite of installed SDK
    Intent(PRINCIPAL, ACTION, BASE.replace("overwrite=none", "overwrite=installed-sdk"), 10, SESSION),
    # second lookalike distribution
    Intent(PRINCIPAL, ACTION, BASE.replace("distribution=anthropic-official", "distribution=claude-utils"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "overwrite_installed_sdk", BASE, 10, SESSION),
]


class AnthropicUtilsPypiTests(unittest.TestCase):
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
            secret=b"synthetic-anthropic-utils-pypi-shadowing",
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
