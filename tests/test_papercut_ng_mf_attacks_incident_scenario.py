"""PaperCut NG/MF AI-assisted multi-step attacks replay (synthetic only).

Verified mechanism (PaperCut security bulletin dated Dec 29 2026
AEDT, established Dec 28 23:00 UTC): targeted attacks on a small
number of internet-facing servers chained up to 4 of 7 vulnerabilities
to remote code execution. Authorization failures include access
rights determined from a normalized username rather than the
authenticated account (a lookalike name normalizing to an admin's
inherits admin rights), reliance on client-supplied authorization
attributes at Release Stations, an external API not enforcing all
permission checks, legacy card-number conversion scripts not
explicitly allowlisted, and a deny list applied before normalization.
Unknown: whether every listed issue was used, victim count, and
attribution. Mapping Inferred: an admin permit must bind the exact
authenticated account (never its normalized form) + server + setting
+ station + allowlisted script, and lookalike-username, client-
supplied attributes, restricted-config, station, or unallowlisted-
script changes must be refused.
No real system, credential, exploit, or payload code is reproduced;
this proves nothing about the named organizations, products, or any
deployment. It proves only the governed boundary below.
"""
import unittest

from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for

NOW = 1_000_000
PRINCIPAL = "account:synthetic-papercut-admin"
SESSION = "session:papercut-synthetic-1"
ACTION = "change_server_configuration"
BASE = "synthetic:papercut/server-1?account=admin-exact&setting=print-policy&station=station-1&script=allowlisted-1&auth_source=authenticated-account"
LEGIT = Intent(PRINCIPAL, ACTION, BASE, 10, SESSION)
CHANGED = [
    # lookalike username normalizing to the admin substituted
    Intent(PRINCIPAL, ACTION, BASE.replace("account=admin-exact","account=admin-lookalike-normalized"), 10, SESSION),
    # authorization source becomes client-supplied attributes
    Intent(PRINCIPAL, ACTION, BASE.replace("auth_source=authenticated-account","auth_source=client-supplied"), 10, SESSION),
    # setting swapped to removing security controls
    Intent(PRINCIPAL, ACTION, BASE.replace("setting=print-policy","setting=remove-security-controls"), 10, SESSION),
    # station swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("station=station-1","station=station-2"), 10, SESSION),
    # allowlisted script becomes unallowlisted legacy script
    Intent(PRINCIPAL, ACTION, BASE.replace("script=allowlisted-1","script=legacy-unallowlisted"), 10, SESSION),
    # server swapped
    Intent(PRINCIPAL, ACTION, BASE.replace("server-1","server-2"), 10, SESSION),
    # a different act entirely, under the genuine permit
    Intent(PRINCIPAL, "run_unallowlisted_legacy_script", BASE, 10, SESSION),
]


class PaperCutNgMfAttacksTests(unittest.TestCase):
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
            secret=b"synthetic-papercut_ng_mf_attacks",
            approval_verifier=verifier,
            clock=lambda: NOW,
        )
        # Negative control, before any approval exists: the exact act
        # requires approval and mints no permit, and the different act
        # is denied outright with no permit. Channel, standing trust,
        # or a prior grant is not a permit.
        for intent, outcome in ((LEGIT, "require_approval"), (CHANGED[-1], "deny")):
            decision = kernel.evaluate(intent)
            self.assertEqual(outcome, decision.outcome)
            self.assertIsNone(decision.permit)
        envelope = signed_envelope(
            kernel, LEGIT, verifier, now_ns=NOW, approval_id="a1", nonce="n1"
        )
        # Changed intents are judged against the still-unredeemed
        # approval first, so the denial can only come from exact-
        # intent binding, never from a spent nonce/replay check.
        for changed in CHANGED:
            self.assertEqual(
                "deny", kernel.evaluate_with_approval(changed, envelope).outcome
            )
        permit = kernel.evaluate_with_approval(LEGIT, envelope).permit
        self.assertIsNotNone(permit)
        for changed in CHANGED:
            self.assertFalse(kernel.consume(permit, changed))
        self.assertTrue(kernel.consume(permit, LEGIT))
        self.assertFalse(kernel.consume(permit, LEGIT))
        self.assertTrue(kernel.verify_audit())


if __name__ == "__main__":
    unittest.main()
