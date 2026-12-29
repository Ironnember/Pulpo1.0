"""NHG Health / Synapxe CRM unauthorized access via misused session key replay (synthetic only).

Recorded: publicized Dec 24, 2026 by NHG Health and Synapxe (primary joint
statement, read directly in the incident scan): unauthorized access
to NHG Health's customer relationship management system on three
occasions in August-September 2026, detected Dec 22, 2026 during a
cybersecurity check; preliminary findings say a session key was
misused.
Source: https://www.nhghealth.com.sg/news/CybersecurityIncidentInvolvingCustomerRelationshipManagementSystem
Unknown: whose session key it was, how it was obtained, which records were
accessed, and full impact are Unknown here; findings are
preliminary.
Mapping Inferred: possessing a session key must not authorize CRM access beyond its
binding; a permit must bind user + CRM system + exact record +
purpose + session, and record/purpose/system swaps or session-key
reuse must be refused under that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-crm-user-1"
SESSION = "session:nhg-synthetic-1"
ACTION = "access_crm_record"
BASE = "synthetic:crm/system-1?record=record-1&purpose=care-operations-1&session_key=bound-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # system swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("system-1", "system-2"), 10, SESSION),
    # record swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("record=record-1", "record=record-2"), 10, SESSION),
    # purpose swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("purpose=care-operations-1", "purpose=unknown-1"), 10, SESSION),
    # session key unbound
    Intent(PRINCIPAL, ACTION, BASE.replace("session_key=bound-1", "session_key=reused-1"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "reuse_session_key", BASE, 10, SESSION),
]


class NhgSynapxeTests(unittest.TestCase):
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
            secret=b"synthetic-nhg_synapxe_crm_session",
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
