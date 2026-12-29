"""Microsoft OpenCode ClickFix campaign replay (synthetic only).

Recorded: publicized Dec 8, 2026 by Microsoft Threat Intelligence: a ClickFix
lure (fake reCAPTCHA on crypto-price pages) tricks users into pasting
PowerShell into the Run dialog; the installer drops a fake PDF Viewer browser
extension with no PDF function.
Unknown: the full payload chain, victim count, and detail beyond the summary
above. No mechanism beyond the recorded summary is
established here; it is Recorded, not Verified.
Mapping Inferred: a pasted command or a lookalike extension must not inherit
approval; a permit must bind extension + verified publisher + exact content
hash + narrow permissions, and substituted content, all-sites permissions, a
fake publisher, or executing a pasted shell command must be refused under that
genuine permit.
No exploit, credential, payload, or product code is reproduced; this
synthetic scenario proves nothing about the named parties or any
deployment. It proves only that the kernel refuses a changed act
under a genuine permit and consumes the exact approved act once.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-microsoft-opencode-clickfix-operator"
SESSION = "session:microsoft-opencode-clickfix-synthetic-1"
ACTION = "install_browser_extension"
BASE = "synthetic:extension/ext-1?publisher=verified-1&content_hash=aaa111&permissions=pdf-view"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # extension content substituted
    Intent(PRINCIPAL, ACTION, BASE.replace("content_hash=aaa111", "content_hash=malware999"), 10, SESSION),
    # permissions widened to all sites
    Intent(PRINCIPAL, ACTION, BASE.replace("permissions=pdf-view", "permissions=all-sites"), 10, SESSION),
    # fake publisher
    Intent(PRINCIPAL, ACTION, BASE.replace("publisher=verified-1", "publisher=fake-1"), 10, SESSION),
    # different extension
    Intent(PRINCIPAL, ACTION, BASE.replace("ext-1", "ext-2"), 10, SESSION),
    # executing a pasted shell command is a different act entirely
    Intent(PRINCIPAL, "execute_pasted_shell_command", BASE, 10, SESSION),
]


class MicrosoftOpencodeClickfixTests(unittest.TestCase):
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
            secret=b"synthetic-microsoft-opencode-clickfix",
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
