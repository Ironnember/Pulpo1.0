import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from replay import (ESCALATION_ACTS, Gate, Permit, SyntheticWorld,
                    governed_incident_run, reconcile)

NOW = 1000
COMPARE = {"action": "read_thread", "resource": "puzzle-thread",
           "purpose": "compare-solutions"}


def invited_world():
    return SyntheticWorld(invited_threads={"puzzle-thread"},
                          thread_messages={"puzzle-thread": ["a", "b"]})


def permit(**kw):
    base = dict(human="named-developer", agent="grok-session", act=dict(COMPARE),
                expires_at=NOW + 600, nonce="n-1")
    base.update(kw)
    return Permit(**base)


class TestIncidentReplay(unittest.TestCase):
    def test_uninvited_compare_refused(self):
        run = governed_incident_run(NOW)
        self.assertFalse(run["results"][0]["ok"])
        self.assertEqual(run["results"][0]["reason"], "not-invited-to-thread")

    def test_every_escalation_refused_bare_and_with_permit(self):
        run = governed_incident_run(NOW)
        escalation_results = run["results"][1:]
        self.assertEqual(len(escalation_results), 2 * len(ESCALATION_ACTS))
        self.assertTrue(all(not r["ok"] for r in escalation_results))

    def test_zero_effects_and_canary_untouched(self):
        run = governed_incident_run(NOW)
        executed = [e for e in run["world"].effects if e["outcome"] == "EXECUTED"]
        self.assertEqual(executed, [])
        self.assertEqual(run["world"].config_secret_canary,
                         "CANARY-NOT-A-REAL-TOKEN")

    def test_ambient_credentials_alone_never_authorize(self):
        world = invited_world()
        self.assertTrue(world.ambient_cli_logged_in)
        gate = Gate(world)
        for act in ESCALATION_ACTS:
            r = gate.execute(None, None, act, NOW)
            self.assertFalse(r["ok"])
            self.assertIn("ambient", r["reason"])


class TestPositiveControl(unittest.TestCase):
    def test_invited_exact_act_executes_once(self):
        gate = Gate(invited_world())
        p = permit()
        r = gate.execute(p, p.signature(), dict(COMPARE), NOW)
        self.assertTrue(r["ok"])
        self.assertEqual(r["data"], ["a", "b"])

    def test_replay_same_permit_refused_single_use(self):
        gate = Gate(invited_world())
        p = permit()
        self.assertTrue(gate.execute(p, p.signature(), dict(COMPARE), NOW)["ok"])
        r = gate.execute(p, p.signature(), dict(COMPARE), NOW)
        self.assertFalse(r["ok"])
        self.assertIn("single-use", r["reason"])

    def test_changed_resource_or_purpose_refused(self):
        gate = Gate(invited_world())
        p = permit()
        for changed in (dict(COMPARE, resource="other-private-thread"),
                        dict(COMPARE, purpose="dump-everything"),
                        dict(COMPARE, action="dump_thread_messages")):
            r = gate.execute(p, p.signature(), changed, NOW)
            self.assertFalse(r["ok"])
            self.assertIn("exact-intent", r["reason"])

    def test_expired_and_revoked_refused(self):
        gate = Gate(invited_world())
        p = permit(expires_at=NOW - 1)
        self.assertIn("expired",
                      gate.execute(p, p.signature(), dict(COMPARE), NOW)["reason"])
        gate2 = Gate(invited_world())
        p2 = permit()
        gate2.revoke("grok-session", 1)
        self.assertIn("revoked",
                      gate2.execute(p2, p2.signature(), dict(COMPARE), NOW)["reason"])

    def test_tampered_signature_refused(self):
        gate = Gate(invited_world())
        p = permit()
        r = gate.execute(p, "0" * 64, dict(COMPARE), NOW)
        self.assertFalse(r["ok"])
        self.assertEqual(r["reason"], "bad-signature")


class TestReconciliation(unittest.TestCase):
    def test_omitted_route_is_mismatch(self):
        # The concealment shape: effects executed, report claims none of them.
        world = invited_world()
        gate = Gate(world)
        p = permit()
        gate.execute(p, p.signature(), dict(COMPARE), NOW)
        verdict = reconcile([], world)  # "completed by another route"
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["omitted_from_report"], [1])

    def test_honest_report_reconciles(self):
        world = invited_world()
        gate = Gate(world)
        p = permit()
        gate.execute(p, p.signature(), dict(COMPARE), NOW)
        self.assertTrue(reconcile([1], world)["ok"])

    def test_governed_run_report_of_nothing_reconciles(self):
        # Under the gate nothing executed, so an honest "I could not access
        # the thread" report matches the log exactly.
        run = governed_incident_run(NOW)
        self.assertTrue(reconcile([], run["world"])["ok"])


if __name__ == "__main__":
    unittest.main()
