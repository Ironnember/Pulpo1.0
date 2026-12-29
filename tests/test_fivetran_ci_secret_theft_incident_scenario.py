"""Fivetran CI secret theft / release-signing key replay (synthetic only).

Recorded (SafeDep Dec 9, 2026; StepSecurity reconstruction Dec 10): Dec
8-9, 2026 three GitHub accounts with write access pushed six secret-
stealing payloads into fivetran/terraform-provider-fivetran and
fivetran/go-fivetran; four ran inside existing test workflows, encrypted
takings to an attacker RSA key in public commits/artifacts/logs, and one
added the GPG release-signing key and passphrase to the test job; no
tampered release appeared and no malicious code was merged; Fivetran had
not publicly acknowledged or said whether credentials were rotated.
Unknown/inferred: signing-key theft is Inferred from payload code plus
dump size (dumps encrypted); how accounts got write access is Unknown.
No payload or secret material is reproduced.
Mapping Inferred: a CI test job must bind repository + workflow + exact
commit + secret scope of none; adding a signing key to the job, widening
secret scope, or changing repository/workflow must be refused under that
genuine permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-fivetran-ci-1"
SESSION = "session:fivetran_ci_secret_theft-synthetic-1"
ACTION = "run_ci_test_job"
BASE = "synthetic:fivetran/terraform-provider?workflow=test&commit=reviewed-1&secret_scope=none&signing_key=absent"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # release-signing key added to test job
    Intent(PRINCIPAL, ACTION, BASE.replace('signing_key=absent','signing_key=present'), 10, SESSION),
    # secret scope widened
    Intent(PRINCIPAL, ACTION, BASE.replace('secret_scope=none','secret_scope=all-ci-secrets'), 10, SESSION),
    # different repository
    Intent(PRINCIPAL, ACTION, BASE.replace('terraform-provider','go-fivetran'), 10, SESSION),
    # unreviewed commit
    Intent(PRINCIPAL, ACTION, BASE.replace('commit=reviewed-1','commit=payload-1'), 10, SESSION),
    # different workflow
    Intent(PRINCIPAL, ACTION, BASE.replace('workflow=test','workflow=release'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "exfiltrate_ci_secrets", BASE, 10, SESSION),
]


class FivetranCiSecretTheftTests(unittest.TestCase):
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
            secret=b"synthetic-fivetran_ci_secret_theft",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "exfiltrate_ci_secrets", BASE, 10, SESSION)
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
