"""ONLYOFFICE Workspace CVE-2026-142119 unsigned ViewState execution replay
(synthetic only).

Recorded (scan record, batch 04): first publicized Dec 10, 2026 by
Barricade Cyber Solutions (primary, read directly in the scan; CVE
published Dec 7, 2026), CISA KEV Dec 15, 2026: shipped configuration set
enableViewStateMac off, so unsigned ViewState could be accepted and lead
to execution.

Unknown: the affected deployments, exploitation volume, and loss. The
mechanism is Recorded, not Verified here.

Mapping Inferred: client-supplied state must not execute on trust; a
permit must bind workspace + exact document + signed state digest +
open-only effect, and unsigned state, a swapped document, or a server
command must be refused.

No product, credential, exploit, or deployment code is reproduced; this
proves nothing about any named organization, product, actor, or
deployment, and nothing about artificial intelligence use beyond what
the Recorded line itself attributes.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-onlyoffice-unsigned-viewstate-execution-operator"
SESSION = "session:onlyoffice-unsigned-viewstate-execution-synthetic-1"
ACTION = "open_document"
BASE = (
    "synthetic:workspace/id=ws-1&document=doc-1&"
    "viewstate=signed-digest-1&effect=open_only"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # signed state swapped for unsigned state
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "viewstate=signed-digest-1", "viewstate=unsigned-attacker"
        ),
        10,
        SESSION,
    ),
    # document swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "document=doc-1", "document=doc-2"
        ),
        10,
        SESSION,
    ),
    # open widened to server execution
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "effect=open_only", "effect=execute_on_server"
        ),
        10,
        SESSION,
    ),
    # workspace swapped
    Intent(
        PRINCIPAL,
        ACTION,
        BASE.replace(
            "id=ws-1", "id=ws-2"
        ),
        10,
        SESSION,
    ),
    # executing unsigned client state is a different act entirely
    Intent(
        PRINCIPAL,
        "execute_unsigned_state",
        BASE,
        10,
        SESSION,
    ),
]


class OnlyofficeUnsignedViewstateExecutionTests(unittest.TestCase):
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
            secret=b"synthetic-onlyoffice-unsigned-viewstate-execution",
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
