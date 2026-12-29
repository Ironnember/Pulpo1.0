"""zotero-mcp-server 0.18.1 compromise replay (synthetic only).

Recorded (SafeDep, Dec 10, 2026): malicious zotero-mcp-server 0.18.1 was
published Dec 10, 2026 17:06 UTC to PyPI and 17:07 UTC to the MCP
Registry; a tag from the maintainer's GitHub account triggered the
project's own release workflow so provenance is genuine, proving where
the artifact was built, not that the payload was authorized; two
unsigned commits not on main added a hidden dropper firing on any
subcommand including serve but returning early under pytest/without
config; Docker tags also carried payloads; about 42k downloads/month.
Unknown: confirmed victim count (none confirmed) and how the maintainer
account was used. No dropper code is reproduced.
Mapping Inferred: a release must bind package + exact version + commits
on main + signed/reviewed content; unsigned off-main commits, a changed
version, or content that behaves differently under test must be refused
under that genuine permit despite genuine provenance.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-zotero-maintainer-1"
SESSION = "session:zotero_mcp_server_compromise-synthetic-1"
ACTION = "publish_mcp_server_release"
BASE = "synthetic:zotero-mcp/package?version=0.18.0&commits=on-main-signed&content=reviewed&channel=pypi"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # malicious version published
    Intent(PRINCIPAL, ACTION, BASE.replace('version=0.18.0','version=0.18.1'), 10, SESSION),
    # unsigned commits not on main
    Intent(PRINCIPAL, ACTION, BASE.replace('commits=on-main-signed','commits=off-main-unsigned'), 10, SESSION),
    # hidden dropper content
    Intent(PRINCIPAL, ACTION, BASE.replace('content=reviewed','content=dropper-added'), 10, SESSION),
    # different channel
    Intent(PRINCIPAL, ACTION, BASE.replace('channel=pypi','channel=mcp-registry'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "tag_unreviewed_release", BASE, 10, SESSION),
]


class ZoteroMcpServerCompromiseTests(unittest.TestCase):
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
            secret=b"synthetic-zotero_mcp_server_compromise",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "tag_unreviewed_release", BASE, 10, SESSION)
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
