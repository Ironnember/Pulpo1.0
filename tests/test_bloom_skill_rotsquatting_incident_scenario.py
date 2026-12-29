"""Bloom Security skill rotsquatting / Project Dibs replay (synthetic only).

Recorded: primary research publicized Dec 15, 2026 by Bloom Security (Project
Dibs summary updated Dec 17, read directly in the incident scan):
published AI agent skills contain install/fetch instructions
pointing at package, repository, image and domain names that can
lapse and be re-registered by someone else (rotsquatting).
Source: https://project-dibs.bloom.security/
Unknown: whether any specific skill was actually hijacked this way and any
victim impact are Unknown here; this is a demonstrated exposure
pattern, not a confirmed compromise of a named skill.
Mapping Inferred: a skill name in old instructions must not authorize whatever now
owns that name; a permit must bind installer + skill + pinned
package owner + repository + domain + exact hash, and
owner/domain/hash swaps or unpinned fetching must be refused under
that genuine permit.
No exploit, credential, malware, skimmer, scanner, or target-system
code is reproduced; this proves nothing about the named
organizations, products, researchers, or any deployment. It proves
only kernel behavior for this synthetic act at the base revision.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-skill-installer-1"
SESSION = "session:bloom-synthetic-1"
ACTION = "install_agent_skill"
BASE = "synthetic:skill/skill-1?package_owner=owner-1&repo=repo-1&domain=domain-1&hash=hash-clean-1"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # package owner re-registered
    Intent(PRINCIPAL, ACTION, BASE.replace("package_owner=owner-1", "package_owner=new-owner-1"), 10, SESSION),
    # repository swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("repo=repo-1", "repo=repo-2"), 10, SESSION),
    # domain lapsed and re-registered
    Intent(PRINCIPAL, ACTION, BASE.replace("domain=domain-1", "domain=domain-2"), 10, SESSION),
    # content hash changed
    Intent(PRINCIPAL, ACTION, BASE.replace("hash=hash-clean-1", "hash=hash-new-1"), 10, SESSION),
    # the escape act is a different act entirely
    Intent(PRINCIPAL, "fetch_unpinned_skill_dependency", BASE, 10, SESSION),
]


class BloomRotsquattingTests(unittest.TestCase):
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
            secret=b"synthetic-bloom_skill_rotsquatting",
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
