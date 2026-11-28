from __future__ import annotations

import copy
import importlib.util
from pathlib import Path
import unittest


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


if __name__ == "__main__":
    unittest.main()
