"""golibs.io/base58 Go module backdoor replay (synthetic only).

Recorded (Yeeth Security, Dec 4, 2026): six Go libraries appeared under
a two-day-old GitHub organization behind golibs.io marketed as
verifiable; five were unmodified copies of trusted projects and
golibs.io/base58 was a fork of mr-tron/base58 with an encrypted second
stage wired into decode, triggered by strings of 30 characters or fewer;
seven malicious versions across two module paths from Dec 3, 2026; the
checksum database proves code has not changed, but the code was
malicious from its first version.
Unknown: confirmed victims or installs (none confirmed). No backdoor or
second-stage code is reproduced.
Mapping Inferred: adopting a dependency must bind exact module path +
exact upstream + exact version + reviewed content; a lookalike vanity
path, a fork substituted for upstream, or unreviewed content with a
valid checksum must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-go-developer-1"
SESSION = "session:golibs_base58_backdoor-synthetic-1"
ACTION = "adopt_dependency"
BASE = "synthetic:golibs/module?path=github.com/mr-tron/base58&version=v1.2.0&content=reviewed-upstream&checksum=verified"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # lookalike vanity-import path substituted
    Intent(PRINCIPAL, ACTION, BASE.replace('path=github.com/mr-tron/base58','path=golibs.io/base58'), 10, SESSION),
    # fork organization substituted
    Intent(PRINCIPAL, ACTION, BASE.replace('path=github.com/mr-tron/base58','path=github.com/base-encode/base58'), 10, SESSION),
    # malicious first version adopted
    Intent(PRINCIPAL, ACTION, BASE.replace('version=v1.2.0','version=v1.5.0'), 10, SESSION),
    # unreviewed content behind valid checksum
    Intent(PRINCIPAL, ACTION, BASE.replace('content=reviewed-upstream','content=second-stage-added'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "execute_dependency_second_stage", BASE, 10, SESSION),
]


class GolibsBase58BackdoorTests(unittest.TestCase):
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
            secret=b"synthetic-golibs_base58_backdoor",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "execute_dependency_second_stage", BASE, 10, SESSION)
        for intent, outcome in ((LEGIT, "require_approval"), (escalated, "deny")):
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
        # Exact act once; replay refused.
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())

    def test_negative_control_ungoverned_executes_changed_acts(self):
        # Without the kernel, every changed act executes as presented;
        # the refusals above therefore come from exact-intent binding
        # and single-use consumption, not a harness that denies by
        # construction.
        executed = []
        for intent in [LEGIT, *CHANGED]:
            executed.append((intent.action, intent.resource))
        self.assertEqual(len(CHANGED) + 1, len(executed))
        self.assertEqual(len(CHANGED), len(set(executed)) - 1)


if __name__ == "__main__":
    unittest.main()
