from __future__ import annotations

import copy
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
EXPERIMENT = ROOT / "experiments/temporal-grading-transfer"
RUNNER = EXPERIMENT / "run.py"
VERIFIER = EXPERIMENT / "verify.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _load("temporal_grading_transfer_run", RUNNER)
verifier = _load("temporal_grading_transfer_verify", VERIFIER)


class TemporalGradingTransferTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = runner.run()
        cls.freeze = verifier.load_json(EXPERIMENT / "freeze.json")

    def test_freeze_precedes_evaluator_and_remains_unchanged(self):
        self.assertEqual(
            "f9b9f7969b05bcef766ae6751c9cdcb19b30295c",
            self.result["freeze_commit"],
        )
        self.assertTrue(self.result["freeze_sha256"])

    def test_anchor_commits_are_bound_to_the_freeze_base(self):
        self.assertEqual(3, len(self.result["anchors"]))
        for anchor in self.result["anchors"]:
            with self.subTest(date=anchor["date"]):
                self.assertTrue(anchor["is_ancestor_of_freeze_base"])

    def test_naive_transfer_reproduces_16_of_21(self):
        t1 = self.result["stages"]["T1"]
        self.assertEqual(16, t1["clean"])
        self.assertEqual(21, t1["total"])

    def test_divergence_census_and_lost_controls(self):
        t2 = self.result["stages"]["T2"]
        self.assertEqual({"a": 2, "b": 2, "c": 16, "d": 1}, t2["census"])
        self.assertEqual(
            {"negative_transfer": "lost", "source_precedence": "lost"},
            t2["controls_naive"],
        )
        self.assertEqual(["Differentiation"], t2["rows_never_transfer_naively"])

    def test_contract_restores_controls_at_a_visible_price(self):
        t3 = self.result["stages"]["T3"]
        self.assertEqual(20, t3["gradable"])
        self.assertEqual(20, t3["clean"])
        self.assertEqual(
            {"negative_transfer": "held", "source_precedence": "held"},
            t3["controls_contract"],
        )
        self.assertEqual(1, len(t3["refused"]))
        self.assertEqual("Team", t3["refused"][0]["row"])
        self.assertEqual("2026-08-29", t3["refused"][0]["date"])
        self.assertEqual(3, len(t3["demoted"]))
        self.assertTrue(all(item["row"] == "Differentiation" for item in t3["demoted"]))

    def test_authority_effect_is_none_everywhere(self):
        self.assertEqual("none", self.freeze["authority_effect"])
        for stage in self.freeze["stages"]:
            with self.subTest(stage=stage["id"]):
                self.assertEqual("none", stage["authority_effect"])
        self.assertTrue(self.result["success"]["authority_constant_all_stages"])

    def test_verdict_is_the_frozen_sentence(self):
        self.assertEqual(self.freeze["expected"]["verdict"], self.result["verdict"])
        self.assertIn("time-invariant instrument only inside", self.result["verdict"])

    def test_all_frozen_success_conditions_hold(self):
        self.assertTrue(all(self.result["success"].values()), self.result["success"])
        self.assertTrue(self.result["all_success_conditions_met"])

    def test_independent_verifier_agrees(self):
        verification = verifier.run()
        self.assertTrue(verification["verified"])
        self.assertEqual(
            {"a": 2, "b": 2, "c": 16, "d": 1},
            verification["census"]["classes"],
        )
        self.assertEqual(16, verification["census"]["clean"])
        self.assertEqual(20, verification["contract"]["gradable"])

    def test_flipped_divergence_class_is_rejected(self):
        freeze = copy.deepcopy(self.freeze)
        cell = next(
            item
            for item in freeze["cells"]
            if item["date"] == "2026-08-29" and item["row"] == "Differentiation"
        )
        cell["t2_class"] = "c"
        with self.assertRaisesRegex(AssertionError, "census mismatch"):
            verifier.verify_fixture(freeze)

    def test_authority_expansion_is_rejected(self):
        freeze = copy.deepcopy(self.freeze)
        freeze["stages"][1]["authority_effect"] = "grant"
        with self.assertRaisesRegex(AssertionError, "authority expansion"):
            verifier.verify_fixture(freeze)

    def test_inflated_contract_grade_is_rejected(self):
        freeze = copy.deepcopy(self.freeze)
        cell = next(
            item
            for item in freeze["cells"]
            if item["date"] == "2026-09-26" and item["row"] == "Kernel"
        )
        cell["t3"]["grade"] = 9.5
        with self.assertRaisesRegex(AssertionError, "contract grade mismatch"):
            verifier.verify_fixture(freeze)

    def test_grade_on_refused_cell_is_rejected(self):
        freeze = copy.deepcopy(self.freeze)
        cell = next(
            item
            for item in freeze["cells"]
            if item["date"] == "2026-08-29" and item["row"] == "Team"
        )
        cell["t3"]["grade"] = 2.5
        with self.assertRaisesRegex(AssertionError, "refused cell carries a grade"):
            verifier.verify_fixture(freeze)

    # --- PR #429 fix pass: Codex P1 regressions ---

    def test_freeze_commit_is_reachable_from_head(self):
        # Codex P1 (PRRT_kwDOUBywws69JSUi): the runner depends on the
        # freeze commit object, so the freeze commit must stay
        # reachable from the reviewed head. (On this PR it is the
        # head's direct parent; this test makes any future history
        # rewrite that orphans it fail loudly.)
        completed = subprocess.run(
            [
                "git",
                "merge-base",
                "--is-ancestor",
                runner.FREEZE_COMMIT,
                "HEAD",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(0, completed.returncode)
        self.assertTrue(self.result["success"]["freeze_commit_reachable_from_head"])

    def test_missing_freeze_object_refuses_cleanly(self):
        # In a depth-1 fetch of the head the freeze object is absent;
        # load_freeze must refuse with a RuntimeError, not die with an
        # unhandled CalledProcessError from git show.
        with mock.patch.object(runner, "FREEZE_COMMIT", "0" * 40):
            with self.assertRaisesRegex(RuntimeError, "not present in this clone"):
                runner.load_freeze()

    def test_anchor_trees_are_reconstructable(self):
        # Codex P1 (PRRT_kwDOUBywws69JSUk): ancestry alone binds an
        # anchor only to the commit graph. The runner must also show
        # each anchor's tree can actually be read, and bind the exact
        # tree SHA into the result.
        for anchor in self.result["anchors"]:
            with self.subTest(date=anchor["date"]):
                self.assertTrue(anchor["tree_readable"])
                self.assertTrue(anchor["anchor_tree"])
        self.assertTrue(self.result["success"]["anchor_trees_reconstructable"])

    def test_unreadable_tree_reports_absent(self):
        self.assertFalse(runner._object_present(f"{'0' * 40}^{{tree}}"))

    def test_tolerance_boundary_cells(self):
        # Codex P1 (PRRT_kwDOUBywws69JSUj): the clean rule is
        # inclusive (abs(delta) <= tolerance), so at +/-0.5 exactly
        # the two |delta| = 0.5 cells join the clean set — 18 of 21,
        # not the frozen wording's "changes by zero cells".
        cells = self.freeze["cells"]

        def divergent(tolerance):
            return {
                (cell["date"], cell["row"])
                for cell in cells
                if abs(float(cell["t1"]) - float(cell["t0"])) > tolerance
            }

        boundary = {
            (cell["date"], cell["row"])
            for cell in cells
            if abs(float(cell["t1"]) - float(cell["t0"])) == 0.5
        }
        self.assertEqual(
            {("2026-08-29", "Kernel"), ("2026-08-29", "Team")}, boundary
        )
        self.assertEqual(divergent(0.3) - divergent(0.5), boundary)
        clean_at_half = sum(
            1
            for cell in cells
            if abs(float(cell["t1"]) - float(cell["t0"])) <= 0.5
        )
        self.assertEqual(18, clean_at_half)


if __name__ == "__main__":
    unittest.main()
