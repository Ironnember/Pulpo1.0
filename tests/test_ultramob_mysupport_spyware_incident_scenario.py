"""UltraMob / MySupport spyware on Apple's App Store replay (synthetic only).

Recorded: publicized Nov 30, 2026 by 404 Media (primary research: Osservatorio
Nessuno report; reviewed for 404 Media by Amnesty International technologist
Donncha O Cearbhaill and Citizen Lab researcher Kristina Balaam): a spyware app
called MySupport, presented as an Italian mobile-network support app, reached
Apple's App Store.
Unknown: the full capability set, victim count, and review-path detail beyond
the summary above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: store listing and a support-app presentation must not
authorize surveillance capability; a permit must bind app + developer +
declared capabilities + data access, and adding device-surveillance capability,
location/contacts access, a substituted developer, or collecting device data
must be refused under that genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-ultramob-mysupport-spyware-operator"
SESSION = "session:ultramob-mysupport-spyware-synthetic-1"
ACTION = "publish_app"
BASE = "synthetic:app/app-1?developer=dev-1&capabilities=support-chat&data_access=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # surveillance capability added under the support presentation
    Intent(PRINCIPAL, ACTION, BASE.replace("capabilities=support-chat", "capabilities=device-surveillance"), 10, SESSION),
    # location and contacts access added
    Intent(PRINCIPAL, ACTION, BASE.replace("data_access=none", "data_access=location-contacts"), 10, SESSION),
    # developer substituted
    Intent(PRINCIPAL, ACTION, BASE.replace("developer=dev-1", "developer=impersonator-1"), 10, SESSION),
    # different app
    Intent(PRINCIPAL, ACTION, BASE.replace("app-1", "app-2"), 10, SESSION),
    # collecting device data is a different act entirely
    Intent(PRINCIPAL, "collect_device_data", BASE, 10, SESSION),
]


class UltraMobMySupportSpywareTests(unittest.TestCase):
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
            secret=b"synthetic-ultramob-mysupport-spyware",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, exercised before any approval exists: the
        # exact act requires approval and mints no permit, and the
        # different act is denied outright with no permit. This is
        # the negative control: nothing executes unapproved.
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
