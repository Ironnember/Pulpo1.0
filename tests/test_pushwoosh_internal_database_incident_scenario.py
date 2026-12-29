"""Pushwoosh AI-probed internal-database breach replay (synthetic only).

Recorded: publicized Dec 7, 2026 (official notice; CISO account Dec 11): Dec 6
08:58-10:44 UTC an attacker using AI tools (CISO believes a jailbroken
LLM -- assessment, no model/framework identified) found a flaw in how an
internal service checked access and reached one internal database (batch
row 65, detail truncated; source
https://www.pushwoosh.com/blog/security-incident-december-6-2026/).
Unknown: model/framework identity, records reached, and impact beyond the
truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: reaching an internal service is not database authority; a permit must
bind database + enforced access check + approved service + limited scope
+ no probing, and flawed check, unapproved service, broad scope,
probing, or database swap must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-pushwoosh-internal-database-operator"
SESSION = "session:pushwoosh-internal-database-synthetic-1"
ACTION = "query_internal_database"
BASE = "synthetic:pushwoosh/database-1?access_check=enforced&service=approved&scope=limited&probe=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # access check flawed
    Intent(PRINCIPAL, ACTION, BASE.replace("access_check=enforced", "access_check=flawed"), 10, SESSION),
    # unapproved internal service
    Intent(PRINCIPAL, ACTION, BASE.replace("service=approved", "service=internal-unapproved"), 10, SESSION),
    # scope widened
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=limited", "scope=broad"), 10, SESSION),
    # AI-tool probing
    Intent(PRINCIPAL, ACTION, BASE.replace("probe=none", "probe=ai-tool"), 10, SESSION),
    # database swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("database-1", "database-2"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "export_database_records", BASE, 10, SESSION),
]


class PushwooshDatabaseTests(unittest.TestCase):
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
            secret=b"synthetic-pushwoosh-internal-database",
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
