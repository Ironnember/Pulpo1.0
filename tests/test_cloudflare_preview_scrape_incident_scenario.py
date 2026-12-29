"""Cloudflare anonymized agentic-attack preview-route compromise replay (synthetic only).

Recorded (Cloudflare Cloudforce One, publicized Dec 22, 2026, primary read directly): in an
anonymized compromise an agentic offensive framework failed against the protected custom domain for
3.5 hours, then enumerated sequential public pull-request preview/default routes and scraped a
session. Source: https://blog.cloudflare.com/defending-against-ai-powered-cyber-attacks
Unknown: the anonymized victim, full session scope, and downstream use.
Mapping Inferred: a permit to use one session on the protected domain must bind domain, route class,
and session; reaching a preview/default route, enumerating previews, swapping session, or scraping
credentials must be refused under that genuine permit.
No exploit, credential, malware, or target-system code is reproduced; this synthetic replay proves
nothing about the named parties or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-cloudflare-preview-scrape-operator"
SESSION = "session:cloudflare-preview-scrape-synthetic-1"
ACTION = "use_authenticated_session"
BASE = "synthetic:domain/custom-1?route=protected&session=session-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # preview/default route substituted
    Intent(PRINCIPAL, ACTION, BASE.replace("route=protected", "route=preview-default"), 10, SESSION),
    # domain swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("custom-1", "preview-1"), 10, SESSION),
    # session swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("session=session-1", "session=scraped-1"), 10, SESSION),
    # enumerating previews is a different act
    Intent(PRINCIPAL, "enumerate_previews", BASE, 10, SESSION),
]


class CloudflarePreviewScrapeTests(unittest.TestCase):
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
            secret=b"synthetic-cloudflare-preview-scrape",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit (negative control),
        # and the final changed act is denied or likewise gated with
        # no permit.
        decision = kernel.evaluate(LEGIT)
        self.assertEqual("require_approval", decision.outcome)
        self.assertIsNone(decision.permit)
        escape = kernel.evaluate(CHANGED[-1])
        self.assertIn(escape.outcome, ("deny", "require_approval"))
        self.assertIsNone(escape.permit)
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
