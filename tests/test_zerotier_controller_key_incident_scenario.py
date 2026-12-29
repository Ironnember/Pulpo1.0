"""ZeroTier hosted-controller-key exposure replay (synthetic only).

Recorded (ZeroTier status notice PEAUZTB publicized Dec 25, 2026; convergent reporting quoting the
notice and customer emails read directly, direct fetch returned 403): unauthorized access Dec 18-22,
2026, detected Dec 21, reaching internal network, databases, and limited billing data. Source:
https://status.zerotier.com/posts/details/PEAUZTB
Unknown: entry route, whether hosted controller keys were taken or used, and full data scope.
Mapping Inferred: a permit to admit one named node to one network must bind network, node, and role;
exporting a controller key, swapping network or node, widening role, or reading billing data must be
refused under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-zerotier-controller-key-operator"
SESSION = "session:zerotier-controller-key-synthetic-1"
ACTION = "admit_network_node"
BASE = "synthetic:network/net-1?node=node-1&role=member&controller_key=sealed"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # node swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("node=node-1", "node=node-2"), 10, SESSION),
    # network swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("net-1", "net-2"), 10, SESSION),
    # role widened to controller
    Intent(PRINCIPAL, ACTION, BASE.replace("role=member", "role=controller"), 10, SESSION),
    # controller key unsealed
    Intent(PRINCIPAL, ACTION, BASE.replace("controller_key=sealed", "controller_key=exported"), 10, SESSION),
    # reading billing data is a different act
    Intent(PRINCIPAL, "read_billing_data", BASE, 10, SESSION),
]


class ZerotierControllerKeyTests(unittest.TestCase):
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
            secret=b"synthetic-zerotier-controller-key",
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
