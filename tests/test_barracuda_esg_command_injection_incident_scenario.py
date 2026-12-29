"""Barracuda Email Security Gateway unauthenticated command injection replay (synthetic only).

Recorded: publicized Dec 16, 2026 by Barracuda (primary advisory, read
directly in the incident scan; Mandiant technical advisory via THN
Dec 17): a web-interface component handling the appliance's own mail
logs does not enforce authentication; crafted log content triggered
it to execute arbitrary commands (CVE-2026-151754).
Source: https://trust.barracuda.com/security/cve-2026-151754
Unknown: the full exploitation scope, affected customers, and data impact are
Unknown here; this is distinct from the earlier Barracuda unretired-
vendor-key incident already replayed.
Mapping Inferred: handling the appliance's own logs must not confer command authority;
a permit must bind admin + appliance + authenticated log processing
+ exact log batch, and authentication removal, batch swap, or
command execution must be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-appliance-admin-1"
SESSION = "session:barracuda-esg-synthetic-1"
ACTION = "process_mail_log"
BASE = "synthetic:appliance/gateway-1?auth=authenticated&log_batch=batch-1&mode=parse-only"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # appliance swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("gateway-1", "gateway-2"), 10, SESSION),
    # authentication removed
    Intent(PRINCIPAL, ACTION, BASE.replace("auth=authenticated", "auth=none"), 10, SESSION),
    # log batch swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("log_batch=batch-1", "log_batch=crafted-1"), 10, SESSION),
    # parse-only widened to execute
    Intent(PRINCIPAL, ACTION, BASE.replace("mode=parse-only", "mode=execute"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "execute_appliance_command", BASE, 10, SESSION),
]


class BarracudaEsgTests(unittest.TestCase):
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
            secret=b"synthetic-barracuda_esg_command_injection",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control / Reverse-Darken, exercised before any
        # approval exists: the exact act requires approval and mints
        # no permit, and the escape act is denied outright with no
        # permit. Denials below therefore come from exact-act
        # binding, not from a harness that denies by construction:
        # the genuine act still consumes exactly once afterward.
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
