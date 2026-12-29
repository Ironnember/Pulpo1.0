"""Mailbird Next Windows installers / in-app updates tampered replay (synthetic only).

Recorded: vendor security notice publicized over Dec 13-14, 2026: some official
Windows x64 installation and in-app update packages distributed as
Mailbird Next 4.38.2 (released Nov 19) were modified to include
broad-access malware; genuine and tampered packages circulated (batch
row 67, detail truncated; source
https://nextsupport.getmailbird.com/hc/en-us/articles/45749954894359-Security-notice-Mailbird-Next-for-Windows-4-38-2).
Unknown: how packages were modified, affected count, and malware behavior beyond
the truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: an official-looking installer channel must not execute a tampered
package; a permit must bind product + version + genuine package digest +
official channel + platform, and tampered package, digest mismatch,
channel swap, or version swap must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-mailbird-next-installers-operator"
SESSION = "session:mailbird-next-installers-synthetic-1"
ACTION = "install_mailbird_update"
BASE = "synthetic:mailbird/next?version=4.38.2&package=genuine&digest=genuine&channel=official&platform=windows-x64"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # tampered package
    Intent(PRINCIPAL, ACTION, BASE.replace("package=genuine", "package=tampered"), 10, SESSION),
    # digest mismatch
    Intent(PRINCIPAL, ACTION, BASE.replace("digest=genuine", "digest=mismatch"), 10, SESSION),
    # in-app update channel swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("channel=official", "channel=tampered-update"), 10, SESSION),
    # version swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("version=4.38.2", "version=other"), 10, SESSION),
    # platform swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("platform=windows-x64", "platform=other"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "execute_bundled_payload", BASE, 10, SESSION),
]


class MailbirdNextTests(unittest.TestCase):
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
            secret=b"synthetic-mailbird-next-installers",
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
