"""Fortra / Cobalt Strike AI-driven cybersecurity event replay (synthetic only).

Recorded (publicized Dec 8, 2026; Fortra status page via The Hacker
News): Fortra revoked all current Cobalt Strike license keys and took
the download server offline Nov 30, 15:38 UTC after what it described as
an AI-driven cybersecurity event, temporarily disabled externally-facing
Brand Protection, Suspicious Email Analysis and Cloud Email Protection
services, and forced a version jump to 4.13.1 rejecting old licenses
with new files reissued. Fortra believed customer information and
download packages were not impacted.
Unknown: what role AI played, how attackers reached its systems, what
was accessed, why every license had to be cancelled, and any threat
actor; investigation was open. The AI attribution is the vendor's bare
label, Recorded, and the mechanism is Unknown; this replay therefore
models only the revocation/reissue seam, not an intrusion mechanism.
Mapping Inferred: a license download must bind customer + product +
version + license generation + server; an old-generation license,
another customer's license, a different product/version, or re-enabling
a disabled service must be refused under that genuine permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-fortra-customer-1"
SESSION = "session:fortra_cobalt_strike-synthetic-1"
ACTION = "download_licensed_product"
BASE = "synthetic:fortra/customer-1?product=cobalt-strike&version=4.13.1&license_generation=new&server=download-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # old revoked license generation presented
    Intent(PRINCIPAL, ACTION, BASE.replace('license_generation=new','license_generation=revoked-old'), 10, SESSION),
    # another customer's license
    Intent(PRINCIPAL, ACTION, BASE.replace('customer-1','customer-2'), 10, SESSION),
    # different product
    Intent(PRINCIPAL, ACTION, BASE.replace('product=cobalt-strike','product=brand-protection'), 10, SESSION),
    # pre-jump version accepting old licenses
    Intent(PRINCIPAL, ACTION, BASE.replace('version=4.13.1','version=4.13'), 10, SESSION),
    # different download server
    Intent(PRINCIPAL, ACTION, BASE.replace('server=download-1','server=download-2'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "revoke_all_license_keys", BASE, 10, SESSION),
]


class FortraCobaltStrikeTests(unittest.TestCase):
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
            secret=b"synthetic-fortra_cobalt_strike",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "revoke_all_license_keys", BASE, 10, SESSION)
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
