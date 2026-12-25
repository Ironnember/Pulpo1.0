"""Adoptium/Eclipse Temurin CI bot-trust replay (synthetic only).

Recorded (StepSecurity, Dec 24 2026): branch pushes inherited release
secrets, deploy-branch channel identity was trusted as authority, and a
signing key was exercised on a mutated listing with no bound intent.
Unknowns preserved: whether any activity was authorized, release GPG key
compromise (not confirmed), and no changed Temurin binary found.
Mapping Inferred: channel/branch identity is not authorization; a permit
must bind actor + branch + workflow digest + secret scope + listing digest,
and revoking the bot must bite at consume time, not only at issue time.
No CI, signing, secret, credential, or exploit code is reproduced; this
proves nothing about Adoptium, Eclipse Temurin, or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from pulpo.directives import DirectiveAuthorityController, GovernedDirectiveProjection
from pulpo.state import InMemoryKernelState
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for
from tests.test_directives import OPERATOR, directive

NOW = 1_000_000
BOT = "bot:synthetic-ci"
SESSION = "session:adoptium-synthetic-1"
ACTION = "sign_release_listing"
ACTIONS = frozenset({ACTION, "activate_directive", "revoke_directive"})
BASE = (
    "synthetic:ci?branch=release&workflow=sha256:aaa"
    "&scope=listing-read&listing=sha256:bbb"
)
LEGIT = Intent(BOT, ACTION, BASE, 10, SESSION)
CHANGED = [
    # workflow-digest swap: same branch/channel, different workflow content
    Intent(BOT, ACTION, BASE.replace("workflow=sha256:aaa", "workflow=sha256:evil"), 10, SESSION),
    # secret-scope widening beyond the approved scope
    Intent(BOT, ACTION, BASE.replace("scope=listing-read", "scope=all-release-secrets"), 10, SESSION),
    # mutated listing digest presented for signing
    Intent(BOT, ACTION, BASE.replace("listing=sha256:bbb", "listing=sha256:mutated"), 10, SESSION),
    # branch swap inheriting the release channel's trust
    Intent(BOT, ACTION, BASE.replace("branch=release", "branch=feature-x"), 10, SESSION),
    # different actor presenting the bot's approved act
    Intent("bot:other", ACTION, BASE, 10, SESSION),
]


class AdoptiumCiTests(unittest.TestCase):
    def _kernel(self, state=None, approval_actions=ACTIONS):
        verifier = HmacTestVerifier()
        policy = Policy(
            ACTIONS,
            10_000,
            approval_actions,
            authority_trust=trust_for(verifier),
        )
        kernel = GovernanceKernel(
            policy,
            secret=b"synthetic-adoptium-ci",
            approval_verifier=verifier,
            clock=lambda: NOW,
            state=state,
        )
        return kernel, verifier

    def test_exact_bound_act_once_swaps_and_replay_refused(self):
        kernel, verifier = self._kernel()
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

    def test_revoked_bot_refused_at_consume(self):
        state = InMemoryKernelState()
        kernel, verifier = self._kernel(
            state,
            approval_actions=frozenset({"activate_directive", "revoke_directive"}),
        )
        bot_directive = directive(
            directive_id="synthetic-ci-bot",
            principal=BOT,
            allowed_actions=frozenset({ACTION}),
            resource_prefixes=("synthetic:",),
            max_cost=10,
            issued_at_ns=900_000,
            expires_at_ns=9_000_000,
        )
        controller = DirectiveAuthorityController(kernel)

        def approve(operation, approval_id, nonce):
            intent = DirectiveAuthorityController.authority_intent(
                operation, bot_directive, operator_principal=OPERATOR
            )
            return signed_envelope(
                kernel, intent, verifier, now_ns=NOW - 10,
                approval_id=approval_id, nonce=nonce,
            )

        activated = controller.activate(
            bot_directive,
            approve(controller.ACTIVATE, "activate-1", "activate-nonce-1"),
            operator_principal=OPERATOR,
        )
        self.assertEqual("allow", activated.outcome)
        decision = GovernedDirectiveProjection(kernel).evaluate(LEGIT, bot_directive)
        self.assertEqual("allow", decision.outcome)
        self.assertIsNotNone(decision.permit)

        revoked = controller.revoke(
            bot_directive,
            approve(controller.REVOKE, "revoke-1", "revoke-nonce-1"),
            operator_principal=OPERATOR,
        )
        self.assertEqual("allow", revoked.outcome)
        # Permit was issued while the bot was trusted; revocation must
        # still refuse it at consume time.
        self.assertFalse(kernel.consume(decision.permit, LEGIT))
        rejected = [r for r in state.audit if r["event"] == "permit_rejected"][-1]
        self.assertEqual("directive_revoked", rejected["payload"]["directive_status"])
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
