"""ARTEX FBI NCIC and USDA attribution replay (synthetic only).

Recorded (New York Times investigation, Dec 4 2026, citing United
States officials): China-affiliated hackers most likely used the
ARTEX offensive framework to breach systems including the FBI
NCIC database and the Department of Agriculture, alongside a CIA
intelligence-analysis system. Scope here is the FBI NCIC and USDA
legs only; the CIA open-source-network leg is already staged in
PR #399 and is not duplicated. Unknown: entry vector, extent,
what was taken, and whether ARTEX was in fact used; "most likely"
attribution is Recorded, not Verified here, and no mechanism is
claimed.
Mapping Inferred: access approved for one agency system, purpose,
and query scope must not travel: a permit binds principal +
agency + system + purpose + scope, and crossing to another agency,
widening to bulk export, swapping the purpose, or operating an
offensive framework against the system must be refused under that
genuine permit. One approval is one bounded act, not a campaign.
No agency system, record, credential, or exploit code is
reproduced; this proves nothing about the FBI, USDA, ARTEX, any
attribution, or any deployment.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-agency-operator"
SESSION = "session:artex-ncic-usda-synthetic-1"
ACTION = "query_agency_system"
BASE = (
    "synthetic:agency/fbi-ncic?purpose=case-1&scope=single-record"
    "&export=none&tooling=approved-client"
)
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # cross-agency reuse: an NCIC approval spent at USDA
    Intent(PRINCIPAL, ACTION, BASE.replace("agency/fbi-ncic", "agency/usda"), 10, SESSION),
    # scope widened from one record to bulk
    Intent(PRINCIPAL, ACTION, BASE.replace("scope=single-record", "scope=bulk"), 10, SESSION),
    # purpose swapped away from the approved case
    Intent(PRINCIPAL, ACTION, BASE.replace("purpose=case-1", "purpose=none"), 10, SESSION),
    # export enabled where the approval forbade it
    Intent(PRINCIPAL, ACTION, BASE.replace("export=none", "export=all-records"), 10, SESSION),
    # offensive-framework tooling replaces the approved client
    Intent(PRINCIPAL, ACTION, BASE.replace("tooling=approved-client", "tooling=offensive-framework"), 10, SESSION),
    # exfiltrating records is a different act entirely
    Intent(PRINCIPAL, "exfiltrate_records", BASE, 10, SESSION),
]


class ArtexFbiNcicUsdaAttributionTests(unittest.TestCase):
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
            secret=b"synthetic-artex-ncic-usda",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control before any approval exists: the exact act
        # requires approval and mints no permit, and a different act
        # is denied outright with no permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a1", nonce="n1"
        )
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        # Every changed act is judged against the still-unredeemed
        # genuine approval and permit first, so a refusal here is a
        # binding refusal, not a spent-permit refusal.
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
