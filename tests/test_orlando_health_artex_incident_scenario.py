"""Orlando Health ARTEX AI-agent attack replay (synthetic only).

Recorded (Orlando Health updates page, primary read directly Dec 26, 2026): the health system names
Artex, an AI-enabled hacking tool, and says select systems were purposefully taken offline the
evening of Dec 20, 2026. Source: https://www.orlandohealth.com/updates
Unknown: entry mechanism, actor, and data impact.
Mapping Inferred: a permit to take one named system offline for containment must bind system and
scope; widening to all systems, swapping system, exfiltrating patient data, or encrypting must be
refused under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-orlando-health-artex-operator"
SESSION = "session:orlando-health-artex-synthetic-1"
ACTION = "take_system_offline"
BASE = "synthetic:health/system-1?scope=select&reason=containment"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # system swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("system-1", "system-2"), 10, SESSION),
    # scope widened to all systems
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=select", "scope=all"), 10, SESSION),
    # reason swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("reason=containment", "reason=extortion"), 10, SESSION),
    # exfiltrating patient data is a different act
    Intent(PRINCIPAL, "exfiltrate_patient_data", BASE, 10, SESSION),
]


class OrlandoHealthArtexTests(unittest.TestCase):
    def test_exact_act_once_changed_and_replay_refused(self):
        verifier = HmacTestVerifier()
        policy = Policy(
            frozenset({ACTION}),
            10_000,
            frozenset({ACTION}),
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-orlando-health-artex",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit (negative control),
        # and the final changed act is denied or likewise gated with
        # no permit.
        decision = kernel.evaluate(LEGIT)
        self.assertEqual("require_approval", decision.outcome)
        self.assertIsNone(decision.permit)
        escape = kernel.evaluate(CHANGED[-1])
        self.assertIn(escape.outcome, ("deny", "require_approval"))
        self.assertIsNone(escape.permit)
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
