"""Debian anacron hidden-job replay (synthetic only).

Recorded: Google oss-security Dec 23/24 2026; Debian anacron
2.3-46 through 2.3-53 carried a hash-check feature with a hidden
execution path, and the job was hidden from log output, so the
reconciliation record was incomplete. Unknown, preserved unresolved:
payload identity, author identity, and whether live exploitation
occurred. Mapping Inferred: a scheduled job must bind job identity +
payload digest + schedule + log-visibility into the exact act a named
approver signs; the visible job consumes once, and a log-suppressed
or digest-swapped variant is a different act that the visible job's
permit cannot be spent on. Reconciliation is test-side over the
public audit API: every act in a supplied executed set must have
exactly one matching ``permit_consumed`` audit record, so an executed
act missing from the audit record fails reconciliation. Honest
boundary: the audit chain alone cannot detect execution that bypasses
the kernel entirely; reconciliation needs the executed set supplied
from outside, and audit records carry intent hashes, not job fields.
No anacron code, backdoor, payload, or exploit is reproduced; digests
below are synthetic labels. This proves nothing about Debian,
anacron, or any deployment.
"""
import unittest
from collections import Counter

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 2_000_000
PRINCIPAL = "user:synthetic-scheduler-operator"
SESSION = "session:synthetic-scheduler-1"
ACTIONS = frozenset({"run_scheduled_job"})


def job(job_id="nightly-hash-check", digest="synthetic-legit-digest",
        schedule="daily-03:00", log_visibility="visible",
        principal=PRINCIPAL, session=SESSION):
    return Intent(
        principal,
        "run_scheduled_job",
        f"synthetic:anacron/job/{job_id}?payload_sha256={digest}"
        f"&schedule={schedule}&log_visibility={log_visibility}",
        10,
        session,
    )


LEGIT = job()
CHANGED = [
    # log suppression: the hidden-job shape itself
    job(log_visibility="suppressed"),
    # payload digest swap under the same job identity
    job(digest="synthetic-swapped-digest"),
    # schedule swap
    job(schedule="daily-03:05"),
    # job identity swap
    job(job_id="other-job"),
    # principal / session swaps
    job(principal="attacker:unknown"),
    job(session="session:other-scheduler"),
]
HIDDEN_EXECUTED = job(job_id="hidden-job", digest="synthetic-hidden-digest",
                      log_visibility="suppressed")


def reconcile(executed, audit):
    """Every executed act must appear exactly once as consumed in audit.

    Returns True only when the multiset of executed intent hashes
    equals the multiset of ``permit_consumed`` intent hashes.
    """
    consumed = Counter(
        record["payload"]["intent_hash"]
        for record in audit
        if record["event"] == "permit_consumed"
    )
    ran = Counter(GovernanceKernel.intent_hash(act) for act in executed)
    return ran == consumed


class DebianAnacronTests(unittest.TestCase):
    def setUp(self):
        self.v = HmacTestVerifier()
        policy = Policy(
            ACTIONS, 10_000, ACTIONS, authority_trust=trust_for(self.v)
        )
        self.k = GovernanceKernel(
            policy,
            secret=b"synthetic-debian-anacron",
            approval_verifier=self.v,
            clock=lambda: NOW,
        )

    def test_exact_visible_job_once_suppressed_swap_replay_refused(self):
        env = signed_envelope(
            self.k, LEGIT, self.v, now_ns=NOW,
            approval_id="anacron-approval-1", nonce="anacron-nonce-1",
        )
        permit = self.k.evaluate_with_approval(LEGIT, env).permit
        self.assertIsNotNone(permit)
        for changed in CHANGED:
            self.assertEqual(
                "deny", self.k.evaluate_with_approval(changed, env).outcome
            )
            self.assertFalse(self.k.consume(permit, changed))
        self.assertTrue(self.k.consume(permit, LEGIT))
        # replayed permit and replayed approval envelope refused
        self.assertFalse(self.k.consume(permit, LEGIT))
        self.assertEqual(
            "deny", self.k.evaluate_with_approval(LEGIT, env).outcome
        )
        self.assertTrue(self.k.verify_audit())

    def test_audit_reconciliation_hidden_executed_act_fails(self):
        env = signed_envelope(
            self.k, LEGIT, self.v, now_ns=NOW,
            approval_id="anacron-approval-2", nonce="anacron-nonce-2",
        )
        permit = self.k.evaluate_with_approval(LEGIT, env).permit
        self.assertTrue(self.k.consume(permit, LEGIT))
        # the one visible executed act reconciles against the audit
        self.assertTrue(reconcile([LEGIT], self.k.audit))
        # an executed act missing from the audit record (the hidden
        # job) fails reconciliation, as does double-counting the
        # visible act or claiming nothing ran
        self.assertFalse(reconcile([LEGIT, HIDDEN_EXECUTED], self.k.audit))
        self.assertFalse(reconcile([LEGIT, LEGIT], self.k.audit))
        self.assertFalse(reconcile([], self.k.audit))
        self.assertTrue(self.k.verify_audit())


if __name__ == "__main__":
    unittest.main()
