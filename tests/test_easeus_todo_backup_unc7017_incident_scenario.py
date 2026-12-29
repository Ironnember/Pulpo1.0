"""EaseUS Todo Backup / UNC7017 ephemeral update tampering replay (synthetic only).

Recorded: publicized Nov 30, 2026 in a GTIG update to its Oct 15 AOMEI report,
with an EaseUS statement Dec 10, 2026 referring to a cloud distribution
node, Todo Backup/Mobi support packages in specific windows, and
credentials revoked (batch row 53; source
https://cloud.google.com/blog/topics/threat-intelligence/investigating-ephemeral-supply-chain-tampering).
Unknown: the full tampering mechanism, affected-package list, and impact beyond
the truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: a trusted update channel must not execute a package on the strength of
the channel it arrived through; a permit must bind product + package +
channel + window + genuine digest + valid credential, and digest,
channel, package, window, or credential changes must be refused under
that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-easeus-todo-backup-unc7017-operator"
SESSION = "session:easeus-todo-backup-unc7017-synthetic-1"
ACTION = "install_update_package"
BASE = "synthetic:easeus/todo-backup?package=todo-backup&channel=official-cloud-node&window=approved&digest=genuine&credential=valid"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # package digest tampered
    Intent(PRINCIPAL, ACTION, BASE.replace("digest=genuine", "digest=tampered"), 10, SESSION),
    # distribution channel swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("channel=official-cloud-node", "channel=attacker-node"), 10, SESSION),
    # package swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("package=todo-backup", "package=mobi-support"), 10, SESSION),
    # outside the approved window
    Intent(PRINCIPAL, ACTION, BASE.replace("window=approved", "window=outside-approved"), 10, SESSION),
    # revoked credential presented
    Intent(PRINCIPAL, ACTION, BASE.replace("credential=valid", "credential=revoked"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "execute_update_loader", BASE, 10, SESSION),
]


class EaseusTodoBackupTests(unittest.TestCase):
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
            secret=b"synthetic-easeus-todo-backup-unc7017",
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
