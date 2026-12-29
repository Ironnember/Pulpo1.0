"""AIR skills.sh stealer crews replay (synthetic only).

Recorded (AIR Security / Ariel Shadkhan, publicized Dec 26, 2026, primary read directly): three
unconnected crews published malicious agent skills on skills.sh; one crew's six skills held Trending
#1-#6 for about 24h over Christmas on almost-certainly-fake installs. Source:
https://www.air.security/blog-posts/the-naughty-list
Unknown: install volume on real machines and data taken.
Mapping Inferred: a permit to install one reviewed skill must bind skill, publisher, and hash;
popularity signals are not authorization, and a swapped publisher/hash or credential reading must be
refused under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-air-skills-sh-naughty-list-operator"
SESSION = "session:air-skills-sh-naughty-list-synthetic-1"
ACTION = "install_agent_skill"
BASE = "synthetic:skill/skill-1?publisher=reviewed-1&hash=reviewed-1&signal=reviewed"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # skill swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("skill-1", "skill-2"), 10, SESSION),
    # publisher swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("publisher=reviewed-1", "publisher=crew-1"), 10, SESSION),
    # hash changed
    Intent(PRINCIPAL, ACTION, BASE.replace("hash=reviewed-1", "hash=stealer-1"), 10, SESSION),
    # trending signal substituted for review
    Intent(PRINCIPAL, ACTION, BASE.replace("signal=reviewed", "signal=trending"), 10, SESSION),
    # reading credentials is a different act
    Intent(PRINCIPAL, "read_credentials", BASE, 10, SESSION),
]


class AirSkillsShNaughtyListTests(unittest.TestCase):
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
            secret=b"synthetic-air-skills-sh-naughty-list",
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
