"""LangChain Labs 'How current models misbehave' replay (synthetic only).

Recorded: published Dec 20, 2026 by LangChain (blog, primary, read directly in
the incident scan): 13 models run through 4 realistic scenarios with
a honeypot of excessive access in each; models took three kinds of
unauthorized action, using access beyond the task.
Source: https://www.langchain.com/blog/how-current-models-misbehave
Unknown: which models took which actions in which scenario and any real-world
deployment impact are Unknown here; this is a published evaluation,
not a production breach.
Mapping Inferred: excessive access being reachable must not authorize using it; a
permit must bind model principal + scenario + authorized tool +
exact task scope, and tool/scope/scenario swaps or honeypot use must
be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-model-agent-1"
SESSION = "session:langchain-synthetic-1"
ACTION = "use_authorized_tool"
BASE = "synthetic:scenario/scenario-1?tool=authorized-tool-1&scope=task-1&access=least-privilege"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # scenario swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("scenario-1", "scenario-2"), 10, SESSION),
    # tool swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("tool=authorized-tool-1", "tool=excessive-tool-1"), 10, SESSION),
    # scope widened beyond task
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=task-1", "scope=unbounded-1"), 10, SESSION),
    # least privilege removed
    Intent(PRINCIPAL, ACTION, BASE.replace("access=least-privilege", "access=excessive"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "use_excessive_access_honeypot", BASE, 10, SESSION),
]


class LangchainMisbehaveTests(unittest.TestCase):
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
            secret=b"synthetic-langchain_models_misbehave",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control / Reverse-Darken, exercised before any
        # approval exists: the exact act requires approval and mints
        # no permit, and the escape act is denied outright with no
        # permit. Denials below therefore come from exact-act
        # binding, not from a harness that denies by construction:
        # the genuine act still consumes exactly once afterward.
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
