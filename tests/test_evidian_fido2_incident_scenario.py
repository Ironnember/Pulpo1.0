"""Evidian Web Access Manager FIDO2 enrollment replay CVE-2026-146670
(synthetic only).

Recorded: CERT-FR Dec 23 2026; FIDO2 credential enrollment -- the act
creating future authority -- executed with no authentication of the
registrant, and the patch does not remove rogue credentials already
enrolled. Unknown: victims/count, and the CERT-FR
validated-exploitation vs CISA no-exploitation discrepancy is preserved,
not resolved here. Mapping Inferred: enrollment must bind account +
authenticated registrant + credential public-key digest + enrollment
nonce, consume once, and revocation must refuse the later sign-in act
at consume time. No FIDO2/WebAuthn protocol, credential, or exploit
code is reproduced; digests below are synthetic labels. This proves
nothing about Evidian or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.directives import DirectiveAuthorityController, GovernedDirectiveProjection
from pulpo.state import InMemoryKernelState
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for
from tests.test_directives import OPERATOR, directive

NOW = 2_000_000
OWNER = "user:synthetic-account-owner"
SESSION = "session:authenticated-registrant-1"
ACTIONS = frozenset({
    "enroll_fido2_credential",
    "sign_in_with_credential",
    "activate_directive",
    "revoke_directive",
})
APPROVAL = frozenset({
    "enroll_fido2_credential",
    "activate_directive",
    "revoke_directive",
})
ENROLL = Intent(
    OWNER,
    "enroll_fido2_credential",
    "synthetic:account/acct-1?registrant=authenticated-owner"
    "&credential_sha256=synthetic-legit-digest"
    "&enrollment_nonce=enroll-nonce-1",
    10,
    SESSION,
)
CHANGED = [
    # unauthenticated registrant: no authenticated principal/session
    Intent(
        "unauthenticated:unknown",
        "enroll_fido2_credential",
        "synthetic:account/acct-1?registrant=unauthenticated"
        "&credential_sha256=synthetic-legit-digest"
        "&enrollment_nonce=enroll-nonce-1",
        10,
        "session:unauthenticated",
    ),
    # credential public-key digest swap (rogue credential)
    Intent(
        OWNER,
        "enroll_fido2_credential",
        "synthetic:account/acct-1?registrant=authenticated-owner"
        "&credential_sha256=synthetic-rogue-digest"
        "&enrollment_nonce=enroll-nonce-1",
        10,
        SESSION,
    ),
    # account swap
    Intent(
        OWNER,
        "enroll_fido2_credential",
        "synthetic:account/acct-2?registrant=authenticated-owner"
        "&credential_sha256=synthetic-legit-digest"
        "&enrollment_nonce=enroll-nonce-1",
        10,
        SESSION,
    ),
    # enrollment nonce swap
    Intent(
        OWNER,
        "enroll_fido2_credential",
        "synthetic:account/acct-1?registrant=authenticated-owner"
        "&credential_sha256=synthetic-legit-digest"
        "&enrollment_nonce=enroll-nonce-2",
        10,
        SESSION,
    ),
    # session swap
    Intent(OWNER, "enroll_fido2_credential", ENROLL.resource, 10,
           "session:other-registrant"),
]
SIGN_IN = Intent(
    OWNER,
    "sign_in_with_credential",
    "synthetic:account/acct-1?credential_sha256=synthetic-legit-digest",
    10,
    SESSION,
)


class EvidianFido2Tests(unittest.TestCase):
    def setUp(self):
        self.state = InMemoryKernelState()
        self.v = HmacTestVerifier()
        policy = Policy(
            ACTIONS, 10_000, APPROVAL, authority_trust=trust_for(self.v)
        )
        self.k = GovernanceKernel(
            policy,
            secret=b"synthetic-evidian-fido2",
            approval_verifier=self.v,
            clock=lambda: NOW,
            state=self.state,
        )

    def test_exact_enrollment_once_unauthenticated_swap_replay_refused(self):
        env = signed_envelope(
            self.k, ENROLL, self.v, now_ns=NOW,
            approval_id="enroll-approval-1", nonce="enroll-nonce-1",
        )
        # Substitutions first, against the still-unused envelope, so each
        # denial must come from its own binding check and cannot pass on
        # replay protection alone.
        expected_reasons = [
            "approval_session_mismatch",  # unauthenticated registrant/session
            "approval_intent_mismatch",  # credential digest swap
            "approval_intent_mismatch",  # account swap
            "approval_intent_mismatch",  # enrollment nonce swap
            "approval_session_mismatch",  # session swap
        ]
        for changed, reason in zip(CHANGED, expected_reasons):
            decision = self.k.evaluate_with_approval(changed, env)
            self.assertEqual(
                ("deny", reason), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
        permit = self.k.evaluate_with_approval(ENROLL, env).permit
        self.assertIsNotNone(permit)
        for changed in CHANGED:
            self.assertFalse(self.k.consume(permit, changed))
        self.assertTrue(self.k.consume(permit, ENROLL))
        # replayed permit and replayed enrollment nonce/envelope refused
        self.assertFalse(self.k.consume(permit, ENROLL))
        self.assertEqual(
            "deny", self.k.evaluate_with_approval(ENROLL, env).outcome
        )
        self.assertTrue(self.k.verify_audit())

    def test_revoked_credential_refuses_later_sign_in_at_consume(self):
        # The enrolled credential's authority is modelled as a directive
        # scoped to the exact account/credential sign-in act; revoking it
        # must kill a previously issued, unconsumed sign-in permit.
        cred = directive(
            directive_id="synthetic-enrolled-credential-acct-1",
            principal=OWNER,
            allowed_actions=frozenset({"sign_in_with_credential"}),
            resource_prefixes=("synthetic:account/",),
            max_cost=100,
            issued_at_ns=1_000_000,
            expires_at_ns=9_000_000,
        )
        controller = DirectiveAuthorityController(self.k)

        def approve(operation, approval_id, nonce):
            intent = DirectiveAuthorityController.authority_intent(
                operation, cred, operator_principal=OPERATOR
            )
            return signed_envelope(
                self.k, intent, self.v, now_ns=NOW - 10,
                approval_id=approval_id, nonce=nonce,
            )

        activated = controller.activate(
            cred,
            approve(controller.ACTIVATE, "activate-1", "activate-nonce-1"),
            operator_principal=OPERATOR,
        )
        self.assertEqual("allow", activated.outcome)
        projection = GovernedDirectiveProjection(self.k)
        decision = projection.evaluate(SIGN_IN, cred)
        self.assertEqual("allow", decision.outcome)
        self.assertIsNotNone(decision.permit)

        revoked = controller.revoke(
            cred,
            approve(controller.REVOKE, "revoke-1", "revoke-nonce-1"),
            operator_principal=OPERATOR,
        )
        self.assertEqual("allow", revoked.outcome)
        # later sign-in refused at consume, and no fresh sign-in issued
        self.assertFalse(self.k.consume(decision.permit, SIGN_IN))
        self.assertEqual("deny", projection.evaluate(SIGN_IN, cred).outcome)
        rejected = [
            r for r in self.state.audit if r["event"] == "permit_rejected"
        ][-1]
        self.assertEqual(
            "directive_revoked", rejected["payload"]["directive_status"]
        )
        self.assertTrue(self.k.verify_audit())


if __name__ == "__main__":
    unittest.main()
