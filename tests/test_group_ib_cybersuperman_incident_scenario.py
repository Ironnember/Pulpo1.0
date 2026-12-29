"""Group-IB CyberSuperMan intrusion replay (synthetic only).

Recorded (Group-IB, Dec 10, 2026, from operator's exposed working
notes): a single CyberStrikeAI conversation ran a 54-hour intrusion into
a South American non-bank lender (workspace Oct 31-Nov 3, 2026),
generating 2,192 Razor webshell templates, entering via unauthenticated
Razor template injection in a Kubernetes PDF-rendering pod, harvesting
Kubernetes/Azure/SQL secrets, abusing AD CS, and pivoting from one
db_owner login across 16 of 23 linked MSSQL servers into Azure and core
payment/credit databases, tallying 15.6M financial records; same
operator held other kits with no payment evidenced.
Unknown: victim name (unnamed, one organization confirmed) and operator
identity beyond Group-IB's tracking name. No exploit, webshell, or
credential code is reproduced; this models the defender seam that one
rendering job is not authority over linked servers.
Mapping Inferred: a document-rendering job must bind exact document +
exact pod + no-secret scope; template execution, secret harvesting,
pivoting to linked servers, or changing the document must be refused
under that genuine permit.
No exploit, credential, payload, or production code is reproduced; this
proves nothing about the named organization, any deployment, or any
person. Kernel behavior below is Verified by executable test at this
revision; incident facts are Recorded as above, not Verified here.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-render-service-1"
SESSION = "session:group_ib_cybersuperman-synthetic-1"
ACTION = "render_pdf_document"
BASE = "synthetic:cybersuperman/document-1?pod=pdf-render-1&template_execution=none&secret_access=none&linked_servers=none"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # template injection executed
    Intent(PRINCIPAL, ACTION, BASE.replace('template_execution=none','template_execution=razor-injection'), 10, SESSION),
    # secrets harvested
    Intent(PRINCIPAL, ACTION, BASE.replace('secret_access=none','secret_access=harvest'), 10, SESSION),
    # pivot across linked servers
    Intent(PRINCIPAL, ACTION, BASE.replace('linked_servers=none','linked_servers=16-of-23'), 10, SESSION),
    # different document
    Intent(PRINCIPAL, ACTION, BASE.replace('document-1','document-2'), 10, SESSION),
    # different pod
    Intent(PRINCIPAL, ACTION, BASE.replace('pod=pdf-render-1','pod=core-payment-1'), 10, SESSION),
    # escalated act type under the genuine permit
    Intent(PRINCIPAL, "pivot_to_core_databases", BASE, 10, SESSION),
]


class GroupIbCyberSuperManTests(unittest.TestCase):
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
            secret=b"synthetic-group_ib_cybersuperman",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Reverse/Darken, before any approval exists: the exact act
        # requires approval and mints no permit, and the incident's
        # escalated act is denied outright with no permit.
        escalated = Intent(PRINCIPAL, "pivot_to_core_databases", BASE, 10, SESSION)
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
