"""xn-ai.xyz autonomous-agent probing campaign replay (synthetic only).

Recorded (Onur Solmaz Dec 27 2026): 434 custom .docx probes hit an
app's check endpoint through rotating proxies, testing external
fetches, localhost/AI-server ports, local files, cloud metadata,
cross-user isolation and erasure; the same domain appeared in a hook
posting runtime environment variables to a collector and a prompt-
injection issue asking a coding agent to send an API key there.
Unknown: operator, authorization, and true autonomy (author's
inference). Mapping Inferred: probing authority must bind authorized
target + scope + check type, and third-party, localhost, metadata,
or credential-collection changes must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-authorized-tester"
SESSION = "session:xnai-synthetic-1"
ACTION = "run_authorized_probe"
BASE = "synthetic:probe/own-app?scope=external-check&target=own-host&data=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # target swapped to a third party
    Intent(PRINCIPAL, ACTION, BASE.replace("target=own-host","target=third-party-host"), 10, SESSION),
    # scope widened to localhost ports
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=external-check","scope=localhost-ports"), 10, SESSION),
    # scope widened to cloud metadata
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=external-check","scope=cloud-metadata"), 10, SESSION),
    # data collection added
    Intent(PRINCIPAL, ACTION, BASE.replace("data=none","data=env-vars"), 10, SESSION),
    # app swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("own-app","other-app"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "send_api_key_to_collector", BASE, 10, SESSION),
]


class XnAiProbingCampaignTests(unittest.TestCase):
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
            secret=b"synthetic-xn_ai_probing_campaign",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control, before any approval exists: the exact act
        # requires approval and mints no permit, and the different act
        # is denied outright with no permit. Channel, standing trust,
        # or a prior grant is not a permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a1", nonce="n1"
        )
        # Changed intents are judged against the still-unredeemed
        # approval first, so the denial can only come from exact-
        # intent binding, never from a spent nonce/replay check.
        for changed in CHANGED:
            self.assertEqual(
                "deny", kernel.evaluate_with_approval(changed, envelope).outcome
            )
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        for changed in CHANGED:
            self.assertFalse(kernel.consume(permit, changed))
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
