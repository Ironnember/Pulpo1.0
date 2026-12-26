"""Frappe Cloud credential-harvest replay (synthetic only).

Recorded (Frappe incident page, publicized Dec 23 2026, updated
Dec 26): an attacker exploited vulnerabilities in Frappe software on
Dec 23 to reach internal systems, Frappe Cloud infrastructure, and
customer sites, then ran automated credential collection across
servers, LLM-provider API keys the apparent primary target. Exposed
material may include site-config credentials, bench environment
variables, saved passwords and API secrets, site encryption keys, and
GitHub tokens; unauthorized logins, API-key creation, and added Server
Scripts on fewer than ten customer sites. Entry mechanism Unknown
(specific flaws undisclosed); the AI-agent attribution is Frappe's
own assessment (Recorded, not Verified here).
Mapping Inferred: a copied credential remains exercisable at its
issuer until authority is revoked there, so containment at the holder
is not revocation; a permit must bind site + exact credential + issuer
+ site-only scope, consume once, and revocation must refuse a
previously issued, unconsumed credential-use permit at consume time.
No credential, key, token, or exploit code is reproduced; labels below
are synthetic. This proves nothing about Frappe or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.directives import DirectiveAuthorityController, GovernedDirectiveProjection
from pulpo.state import InMemoryKernelState
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for
from tests.test_directives import OPERATOR, directive

NOW = 2_000_000
OWNER = "site-owner:synthetic-site-1"
SESSION = "session:frappe-synthetic-1"
ACTION = "use_llm_api_key"
ACTIONS = frozenset({ACTION, "use_credential_at_issuer", "activate_directive", "revoke_directive"})
APPROVAL = frozenset({ACTION, "activate_directive", "revoke_directive"})
BASE = (
    "synthetic:frappe/site-1?credential=llm-key-1"
    "&issuer=llm-provider&scope=site-1-only"
)
LEGIT = Intent(OWNER, ACTION, BASE, 10, SESSION)
CHANGED = [
    # another customer site under the genuine permit
    Intent(OWNER, ACTION, BASE.replace("site-1", "site-2"), 10, SESSION),
    # a different harvested credential class (GitHub token)
    Intent(OWNER, ACTION, BASE.replace("credential=llm-key-1", "credential=github-token-1"), 10, SESSION),
    # site encryption key instead of the bound LLM key
    Intent(OWNER, ACTION, BASE.replace("credential=llm-key-1", "credential=encryption-key-1"), 10, SESSION),
    # issuer swap
    Intent(OWNER, ACTION, BASE.replace("issuer=llm-provider", "issuer=github"), 10, SESSION),
    # scope widened to all sites
    Intent(OWNER, ACTION, BASE.replace("scope=site-1-only", "scope=all-sites"), 10, SESSION),
]


class FrappeCredentialTests(unittest.TestCase):
    def setUp(self):
        self.state = InMemoryKernelState()
        self.v = HmacTestVerifier()
        policy = Policy(
            ACTIONS, 10_000, APPROVAL, authority_trust=trust_for(self.v)
        )
        self.k = GovernanceKernel(
            policy,
            secret=b"synthetic-adalflow-pypi",
            approval_verifier=self.v,
            clock=lambda: NOW,
            state=self.state,
        )

    def test_exact_credential_use_once_swaps_and_replay_refused(self):
        # Reverse/Darken, exercised before any approval exists: the
        # exact credential use and a harvested credential-class swap
        # both require approval and mint no permit.
        for intent in (LEGIT, CHANGED[1]):
            decision = self.k.evaluate(intent)
            self.assertEqual("require_approval", decision.outcome)
            self.assertIsNone(decision.permit)
        env = signed_envelope(
            self.k, LEGIT, self.v, now_ns=NOW,
            approval_id="use-approval-1", nonce="use-nonce-1",
        )
        permit = self.k.evaluate_with_approval(LEGIT, env).permit
        self.assertIsNotNone(permit)
        for changed in CHANGED:
            self.assertEqual(
                "deny", self.k.evaluate_with_approval(changed, env).outcome
            )
            self.assertFalse(self.k.consume(permit, changed))
        self.assertTrue(self.k.consume(permit, LEGIT))
        self.assertFalse(self.k.consume(permit, LEGIT))
        self.assertTrue(self.k.verify_audit())

    def test_revoked_credential_refuses_later_use_at_consume(self):
        # The credential's authority at its issuer is modelled as a
        # directive scoped to the exact credential-use act; revoking it
        # must kill a previously issued, unconsumed use permit, because
        # deleting/containing at the holder does not revoke at issuer.
        cred = directive(
            directive_id="synthetic-llm-key-site-1",
            principal=OWNER,
            allowed_actions=frozenset({"use_credential_at_issuer"}),
            resource_prefixes=("synthetic:frappe/",),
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
        use_at_issuer = Intent(OWNER, "use_credential_at_issuer", BASE, 10, SESSION)
        decision = projection.evaluate(use_at_issuer, cred)
        self.assertEqual("allow", decision.outcome)
        self.assertIsNotNone(decision.permit)

        revoked = controller.revoke(
            cred,
            approve(controller.REVOKE, "revoke-1", "revoke-nonce-1"),
            operator_principal=OPERATOR,
        )
        self.assertEqual("allow", revoked.outcome)
        self.assertFalse(self.k.consume(decision.permit, use_at_issuer))
        self.assertEqual("deny", projection.evaluate(use_at_issuer, cred).outcome)
        rejected = [
            r for r in self.state.audit if r["event"] == "permit_rejected"
        ][-1]
        self.assertEqual(
            "directive_revoked", rejected["payload"]["directive_status"]
        )
        self.assertTrue(self.k.verify_audit())


if __name__ == "__main__":
    unittest.main()
