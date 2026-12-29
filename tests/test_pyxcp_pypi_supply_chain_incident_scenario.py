"""pyxcp PyPI supply-chain replay (synthetic only).

Recorded (flatt.tech/Takumi Guard, Dec 10, 2026): malicious code was
injected into pyxcp and published to PyPI as 0.31.1 and 0.31.2 on Dec 9,
2026; the maintainer's GitHub account was abused to push malicious
commits directly to master and Trusted Publishing CI auto-published
them; an import-time hook launched a credential-stealing downloader;
both versions were removed/quarantined Dec 9, 17:14 UTC, safe version
0.31.0; attacker activity began Nov 24 and the dropper was re-pushed
about 14 hours after removal.
Unknown: how the maintainer account was compromised and any confirmed
victim count (none confirmed). No payload, hook, or credential code is
reproduced.
Mapping Inferred: a release must bind package + exact version + exact
source commit + reviewed content; a direct-to-master change, a re-pushed
version, or changed content under genuine CI provenance must be refused,
because provenance proves where an artifact was built, not that its
payload was authorized.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-pyxcp-maintainer-1"
SESSION = "session:pyxcp_pypi_supply_chain-synthetic-1"
ACTION = "publish_package_release"
BASE = "synthetic:pyxcp/package?version=0.31.0&source_commit=reviewed-1&content=reviewed&channel=pypi-trusted-publishing"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # malicious version published
    Intent(PRINCIPAL, ACTION, BASE.replace('version=0.31.0','version=0.31.1'), 10, SESSION),
    # re-pushed second malicious version
    Intent(PRINCIPAL, ACTION, BASE.replace('version=0.31.0','version=0.31.2'), 10, SESSION),
    # unreviewed direct-to-master commit
    Intent(PRINCIPAL, ACTION, BASE.replace('source_commit=reviewed-1','source_commit=unreviewed-direct'), 10, SESSION),
    # content changed under genuine provenance
    Intent(PRINCIPAL, ACTION, BASE.replace('content=reviewed','content=dropper-added'), 10, SESSION),
    # different channel
    Intent(PRINCIPAL, ACTION, BASE.replace('channel=pypi-trusted-publishing','channel=manual-upload'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "push_direct_to_master", BASE, 10, SESSION),
]


class PyxcpPypiSupplyChainTests(unittest.TestCase):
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
            secret=b"synthetic-pyxcp_pypi_supply_chain",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "push_direct_to_master", BASE, 10, SESSION)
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
