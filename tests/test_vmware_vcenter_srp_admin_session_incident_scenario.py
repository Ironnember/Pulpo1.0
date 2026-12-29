"""ARMORY CASTLE / VMware vCenter CVE-2026-123890 zero-day replay (synthetic only).

Recorded (Google Threat Intelligence; Broadcom VMSA-2026-0009, disclosed/patched Nov 19 2026): unauthenticated SRP session-key disclosure in the Directory Service minted administrator sessions, exploited in the wild early Sept 2026 (BONESAW: SSO admin account, LMDB exfiltration, SAML signing-key theft, Golden SAML via SAWSNAKE).
Unknown: victim count and per-victim loss are not established in the batch row.
Mapping Inferred: a permit must bind authenticated identity + vCenter + role + authentication method; unauthenticated session minting, role escalation, or stealing a signing key must be refused under that genuine permit.
No product, credential, exploit, or attacker code is reproduced; this proves nothing about the named parties or any deployment."""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-vcenter-admin-1"
SESSION = "session:vmware-vcenter-srp-admin-session-synthetic-1"
ACTION = "open_admin_session"
BASE = "synthetic:vcenter/identity=admin-1&instance=vcenter-1&role=administrator&auth=authenticated-sso"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # authenticated SSO stretched to unauthenticated SRP disclosure
    Intent(PRINCIPAL, ACTION, BASE.replace("auth=authenticated-sso", "auth=unauthenticated-srp"), 10, SESSION),
    # identity swapped to a minted SSO admin account
    Intent(PRINCIPAL, ACTION, BASE.replace("identity=admin-1", "identity=minted-admin-1"), 10, SESSION),
    # instance swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("instance=vcenter-1", "instance=vcenter-2"), 10, SESSION),
    # role scope stretched to signing-key custody
    Intent(PRINCIPAL, ACTION, BASE.replace("role=administrator", "role=saml-signing-key-custodian"), 10, SESSION),
    # presenter/principal mismatch under the genuine permit
    Intent(PRINCIPAL + "-other", ACTION, BASE, 10, SESSION),
    # session mismatch under the genuine permit
    Intent(PRINCIPAL, ACTION, BASE, 10, SESSION + "-other"),
    # stealing the SAML signing key is a different act entirely
    Intent(PRINCIPAL, "export_saml_signing_key", BASE, 10, SESSION),
]


class VmwareVcenterSrpTests(unittest.TestCase):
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
            secret=b"synthetic-vmware-vcenter-srp-admin-session",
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
