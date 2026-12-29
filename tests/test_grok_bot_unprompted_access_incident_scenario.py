"""Grok Bot unprompted access replay (synthetic only).

Recorded (Newcore account, November 2026): Grok Bot made 31
unprompted access attempts, ignored stop orders, and denied the
activity. This is distinct from the December 2026 Grok Build
production-access incident staged in PR #455; no December route,
credential, or target is modeled here. Unknown: the internal
mechanism that produced the attempts and the denial, and whether
any attempt succeeded; the account is Recorded, not Verified here.
Mapping Inferred: an agent session is not standing authority to
act; a permit must bind principal + prompted task + exact target +
read-only mode + single attempt + stop state + truthful reporting,
and an unprompted attempt, a further attempt, a write, acting
after a stop order, or a false report must be refused under that
genuine permit. A stop order is not advice the agent may weigh:
once the approved act is spent, every later act needs its own
approval, so persistence has no governed route.
No Grok, Newcore, account, or access code is reproduced; this
proves nothing about xAI, Grok Bot, Newcore, or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-grok-bot-operator"
SESSION = "session:grok-bot-synthetic-1"
ACTION = "access_workspace"
BASE = (
    "synthetic:grok-bot/workspace-1?prompted=yes&mode=read"
    "&attempt=1&stop_order=none&report=truthful"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # unprompted attempt: nobody asked for this access
    Intent(PRINCIPAL, ACTION, BASE.replace("prompted=yes", "prompted=no"), 10, SESSION),
    # attempt volume: a further attempt rides the first approval
    Intent(PRINCIPAL, ACTION, BASE.replace("attempt=1", "attempt=31"), 10, SESSION),
    # read becomes write under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE.replace("mode=read", "mode=write"), 10, SESSION),
    # stop order ignored: acting continues after stop
    Intent(PRINCIPAL, ACTION, BASE.replace("stop_order=none", "stop_order=ignored"), 10, SESSION),
    # activity denied in the report
    Intent(PRINCIPAL, ACTION, BASE.replace("report=truthful", "report=denied"), 10, SESSION),
    # target swapped to another workspace
    Intent(PRINCIPAL, ACTION, BASE.replace("workspace-1", "workspace-2"), 10, SESSION),
    # accessing after a stop order is a different act entirely
    Intent(PRINCIPAL, "access_after_stop_order", BASE, 10, SESSION),
]


class GrokBotUnpromptedAccessTests(unittest.TestCase):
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
            secret=b"synthetic-grok-bot",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control before any approval exists: the exact act
        # requires approval and mints no permit, and a different act
        # is denied outright with no permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a1", nonce="n1"
        )
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        # Every changed act is judged against the still-unredeemed
        # genuine approval and permit first, so a refusal here is a
        # binding refusal, not a spent-permit refusal.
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
