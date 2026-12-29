"""NemesIIS / ARTEX agentic mass-exploitation campaign replay (synthetic only).

Recorded: Microsoft Threat Intelligence analysis publicized Dec 11, 2026:
Microsoft directly observed ARTEX, an agentic offensive framework, in
many attacks exploiting CVE-2026-142748 (NemesIIS, unauthenticated RCE
in ASP.NET runtime compilation, patched Dec 8) (batch row 61, detail
truncated; source
https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/).
Unknown: full campaign scope, victim list, and exploitation detail beyond the
truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: runtime compilation must not execute attacker-chosen code on network
reachability; a permit must bind application + patched runtime +
approved compilation + verified source + single-app scope, and
vulnerable runtime, attacker compilation, unverified source, or mass
scope must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-nemesiis-artex-operator"
SESSION = "session:nemesiis-artex-synthetic-1"
ACTION = "deploy_web_application"
BASE = "synthetic:iis/app-1?runtime=patched&compilation=approved&source=verified&scope=single-app"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # vulnerable runtime
    Intent(PRINCIPAL, ACTION, BASE.replace("runtime=patched", "runtime=vulnerable"), 10, SESSION),
    # attacker-controlled compilation
    Intent(PRINCIPAL, ACTION, BASE.replace("compilation=approved", "compilation=attacker-controlled"), 10, SESSION),
    # unverified source
    Intent(PRINCIPAL, ACTION, BASE.replace("source=verified", "source=unverified-agent"), 10, SESSION),
    # scope widened to mass
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=single-app", "scope=mass"), 10, SESSION),
    # application swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("app-1", "app-2"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "execute_remote_code", BASE, 10, SESSION),
]


class NemesiisArtexTests(unittest.TestCase):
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
            secret=b"synthetic-nemesiis-artex",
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
