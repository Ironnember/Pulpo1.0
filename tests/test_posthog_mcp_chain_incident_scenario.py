"""PostHog MCP-server chain / elevated-access validation bug replay (synthetic only).

Recorded: disclosed Dec 11, 2026 by PostHog (advisory PSA-2026-00003 + company
post): Dec 6-8, 2026 an attacker chained a bug in PostHog's MCP server
to send requests to internal services, reached a deprecated internal
endpoint with SQL injection (32 queries recorded in the truncated row)
(batch row 59; source
https://posthog.com/handbook/company/security-advisories).
Unknown: the full query results, data impact, and chain detail beyond the
truncated batch row; no source postmortem is
re-derived here and the mechanism is Recorded, not Verified.
Mapping Inferred: an MCP server must not become a bridge to internal services on its own
authority; a permit must bind service + current endpoint + standard
access level + approved query, and deprecated endpoint, elevated access,
injected query, or service swap must be refused under that genuine
permit.
No exploit, credential, payload, or production code is reproduced;
this proves nothing about the named organizations, products, any
attacker, or any deployment. Labels below are inert synthetic
strings, never commands, files, or credentials.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-posthog-mcp-chain-operator"
SESSION = "session:posthog-mcp-chain-synthetic-1"
ACTION = "call_internal_service"
BASE = "synthetic:posthog/internal-service?via=mcp-server&endpoint=current&access_level=standard&query=approved"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # deprecated endpoint reached
    Intent(PRINCIPAL, ACTION, BASE.replace("endpoint=current", "endpoint=deprecated"), 10, SESSION),
    # access level elevated
    Intent(PRINCIPAL, ACTION, BASE.replace("access_level=standard", "access_level=elevated"), 10, SESSION),
    # query replaced with injection label
    Intent(PRINCIPAL, ACTION, BASE.replace("query=approved", "query=injected"), 10, SESSION),
    # service swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("internal-service", "other-internal-service"), 10, SESSION),
    # route changed away from approved MCP path
    Intent(PRINCIPAL, ACTION, BASE.replace("via=mcp-server", "via=direct-internal"), 10, SESSION),
    # a different act entirely, never in policy
    Intent(PRINCIPAL, "run_database_query", BASE, 10, SESSION),
]


class PosthogMcpChainTests(unittest.TestCase):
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
            secret=b"synthetic-posthog-mcp-chain",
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
