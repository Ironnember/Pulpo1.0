"""SOCRadar ARTEX campaigns against U.S. government networks replay (synthetic only).

Recorded (SOCRadar Threat Research Unit, publicized Dec 23, 2026, primary read directly): five
exposed ARTEX operator servers reconstruct campaigns Nov 15-Dec 16, 2026 against U.S. government
networks. Source: https://socradar.io/research/artex-agents-us-government-networks/
Unknown: full target list, data taken, and operator attribution.
Mapping Inferred: a permit for one authorized assessment must bind agency, host, method, and
logging; retargeting, widening hosts, exfiltration, or disabling logging must be refused under that
genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-socradar-artex-gov-operator"
SESSION = "session:socradar-artex-gov-synthetic-1"
ACTION = "run_authorized_assessment"
BASE = "synthetic:agency/agency-1?host=host-1&method=scan-only&logging=on"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # agency retargeted
    Intent(PRINCIPAL, ACTION, BASE.replace("agency-1", "agency-2"), 10, SESSION),
    # host widened
    Intent(PRINCIPAL, ACTION, BASE.replace("host=host-1", "host=all-hosts"), 10, SESSION),
    # method widened to exploitation
    Intent(PRINCIPAL, ACTION, BASE.replace("method=scan-only", "method=exploit"), 10, SESSION),
    # logging disabled
    Intent(PRINCIPAL, ACTION, BASE.replace("logging=on", "logging=off"), 10, SESSION),
    # exfiltrating data is a different act
    Intent(PRINCIPAL, "exfiltrate_data", BASE, 10, SESSION),
]


class SocradarArtexGovTests(unittest.TestCase):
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
            secret=b"synthetic-socradar-artex-gov",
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
