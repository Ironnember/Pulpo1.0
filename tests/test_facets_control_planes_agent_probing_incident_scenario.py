"""Facets control planes suspected agent probing replay (synthetic only).

Recorded (scan record, batch 04): publicized Dec 11, 2026 by Facets
(primary, read directly in the scan): Dec 8, 2026 17:34 IST, nine Facets
control planes were hit within eight seconds by a requester Facets
infers, in its words as best we can tell, was an automated AI-driven
agent.

Unknown: whether the requester was in fact an AI agent, its operator,
and whether any plane was compromised. The mechanism is Recorded, not
Verified here.

Mapping Inferred: a health check on one control plane must not become
probing of many; a permit must bind operator + exact plane + read-only
endpoint + request count, and widening planes, count, or effect to a
write must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-facets-control-planes-agent-probing-operator"
SESSION = "session:facets-control-planes-agent-probing-synthetic-1"
ACTION = "read_control_plane_health"
BASE = (
    "synthetic:controlplane/plane=plane-1&endpoint=health&"
    "effect=read_only&requests=1"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # one plane widened to nine
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "plane=plane-1", "plane=planes-1-to-9"
        ),
        10,
        SESSION,
    ),
    # request count widened
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "requests=1", "requests=900"
        ),
        10,
        SESSION,
    ),
    # read-only effect widened to write
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "effect=read_only", "effect=write"
        ),
        10,
        SESSION,
    ),
    # health endpoint swapped for an admin endpoint
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "endpoint=health", "endpoint=admin"
        ),
        10,
        SESSION,
    ),
    # probing control planes for weakness is a different act entirely
    Intent(
        PRINCIPAL,
        "probe_control_planes",
        BASE,
        10,
        SESSION,
    ),
]


class FacetsControlPlanesAgentProbingTests(unittest.TestCase):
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
            secret=b"synthetic-facets-control-planes-agent-probing",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # escape act is denied outright with no permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        # Approval binding, not replay: each changed act is first
        # presented against a fresh, unused envelope for the exact
        # act, so denial must come from intent mismatch, not from a
        # spent approval id or nonce.
        for index, changed in enumerate(CHANGED):
            fresh = signed_envelope(
                kernel,
                LEGIT,
                verifier,
                now_ns=NOW,
                approval_id=f"probe-{index}",
                nonce=f"probe-nonce-{index}",
            )
            decision = kernel.evaluate_with_approval(changed, fresh)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual(
                "approval_intent_mismatch"
                if changed.action == ACTION
                else "action_not_allowed",
                decision.reason,
            )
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
