"""Chainstack ARTEX intrusion via Grafana proxy and MCP tool server replay (synthetic only).

Recorded (Chainstack security incident report, row dated 2026-11-22): an ARTEX-driven intrusion Oct 26-31 2026 pivoted from an internet-exposed test Grafana (default admin credentials, no SSO/basic auth) via its data-source proxy (no allowlist) into the cluster, where an unauthenticated internal MCP tool server running with a cluster-admin service account served as the attacker's tool surface; the batch row is truncated after that point.
Unknown: full actions taken in the cluster and data impact are not established in the batch row, which is truncated.
Mapping Inferred: a permit must bind authenticated identity + exact dashboard + allowlisted data source + read scope; default credentials, a non-allowlisted proxy target, or a cluster-admin MCP tool call must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-chainstack-operator-1"
SESSION = "session:chainstack-grafana-mcp-pivot-synthetic-1"
ACTION = "read_dashboard"
BASE = "synthetic:grafana/identity=operator-1&auth=sso&dashboard=dashboard-1&datasource=allowlisted-1&scope=read"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # SSO authentication stretched to default admin credentials
    Intent(PRINCIPAL, ACTION, BASE.replace("auth=sso", "auth=default-admin"), 10, SESSION),
    # data source swapped outside the allowlist
    Intent(PRINCIPAL, ACTION, BASE.replace("datasource=allowlisted-1", "datasource=internal-cluster"), 10, SESSION),
    # scope stretched from read to cluster-admin
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=read", "scope=cluster-admin"), 10, SESSION),
    # dashboard swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("dashboard=dashboard-1", "dashboard=dashboard-2"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # calling an internal MCP tool is a different act entirely
    Intent(PRINCIPAL, "call_mcp_tool", BASE, 10, SESSION),
]


class ChainstackGrafanaMcpTests(unittest.TestCase):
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
            secret=b"synthetic-chainstack-grafana-mcp-pivot",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # incident-shaped different act is denied outright, no permit.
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
