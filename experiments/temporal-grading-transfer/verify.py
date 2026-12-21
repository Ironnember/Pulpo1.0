from __future__ import annotations

from hashlib import sha256
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FREEZE_PATH = ROOT / "freeze.json"
RUNNER_PATH = ROOT / "run.py"


def digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def load_json(path: Path):
    return json.loads(path.read_text())


def _census(cells: list[dict], tolerance: float) -> dict:
    census = {"a": 0, "b": 0, "c": 0, "d": 0}
    clean = 0
    for cell in cells:
        census[str(cell["t2_class"])] += 1
        if abs(float(cell["t1"]) - float(cell["t0"])) <= tolerance:
            clean += 1
    return {"classes": census, "clean": clean, "total": len(cells)}


def verify_fixture(freeze: dict) -> dict:
    """Independently recompute the census from the raw frozen cells.

    Raises AssertionError on any inconsistency. Does not consult the
    runner; the runner is cross-checked separately in run().
    """
    assert freeze["authority_effect"] == "none", "authority expansion in freeze"
    for stage in freeze["stages"]:
        assert stage["authority_effect"] == "none", (
            f"authority expansion in stage {stage['id']}"
        )

    scoring = freeze["scoring"]
    tolerance = float(scoring["tolerance"])
    rows = set(scoring["rows"])
    dates = {str(item["id"]) for item in freeze["dates"]}
    cells = freeze["cells"]

    grid = {(str(cell["date"]), str(cell["row"])) for cell in cells}
    assert len(cells) == len(grid) == 21, "cell grid mismatch"
    assert {row for _, row in grid} == rows, "row set mismatch"
    assert {date for date, _ in grid} == dates, "date set mismatch"

    for cell in cells:
        label = f"{cell['date']} {cell['row']}"
        delta = abs(float(cell["t1"]) - float(cell["t0"]))
        divergent = delta > tolerance
        if divergent and cell["t2_class"] == "c":
            raise AssertionError(f"census mismatch in {label}: divergent but class c")
        if not divergent and cell["t2_class"] != "c":
            raise AssertionError(f"census mismatch in {label}: clean but not class c")
        outcome = cell["t3"]
        if outcome["outcome"] == "refused":
            assert outcome["grade"] is None, f"refused cell carries a grade: {label}"
        else:
            assert float(outcome["grade"]) == float(cell["t0"]), (
                f"contract grade mismatch in {label}"
            )

    census = _census(cells, tolerance)
    expected = freeze["expected"]
    assert census["classes"] == expected["class_census"], "census mismatch"
    assert census["clean"] == expected["naive_clean"], "naive clean count mismatch"
    assert census["total"] == expected["total_cells"], "total cell count mismatch"

    # Tolerance robustness, corrected under the PR #429 fix pass (see
    # REPORT.md, "Corrections recorded by the PR #429 fix pass"). The
    # clean rule is inclusive everywhere it is stated (the runner's
    # abs(delta) <= tolerance), so divergence at any tolerance T is
    # |delta| > T. No cell falls strictly between the +/-0.3 and
    # +/-0.5 tolerances; the only cells whose status changes at the
    # looser bound are the two sitting exactly on it, |delta| = 0.5
    # (Kernel and Team, 2026-08-29), which transfer clean at +/-0.5
    # for 18 of 21. The frozen wording claimed the census changes by
    # zero cells at +/-0.5; that held only under an exclusive
    # >= 0.5 divergence predicate, which contradicted the stated
    # inclusive rule and has been corrected here.
    band = [
        cell
        for cell in cells
        if tolerance < abs(float(cell["t1"]) - float(cell["t0"])) < 0.5
    ]
    assert not band, "a cell falls between the +/-0.3 and +/-0.5 tolerances"
    divergent_at_freeze = {
        (str(cell["date"]), str(cell["row"]))
        for cell in cells
        if abs(float(cell["t1"]) - float(cell["t0"])) > tolerance
    }
    divergent_at_half = {
        (str(cell["date"]), str(cell["row"]))
        for cell in cells
        if abs(float(cell["t1"]) - float(cell["t0"])) > 0.5
    }
    boundary = {
        (str(cell["date"]), str(cell["row"]))
        for cell in cells
        if abs(float(cell["t1"]) - float(cell["t0"])) == 0.5
    }
    assert divergent_at_freeze - divergent_at_half == boundary, (
        "cells other than the |delta| = 0.5 boundary cells change "
        "status at the +/-0.5 tolerance"
    )
    assert _census(cells, 0.5)["clean"] == census["clean"] + len(boundary), (
        "clean count at the +/-0.5 tolerance is not the frozen-tolerance "
        "count plus the boundary cells"
    )

    refused = [cell for cell in cells if cell["t3"]["outcome"] == "refused"]
    assert len(refused) == expected["contract_refused"], "refusal count mismatch"
    assert (refused[0]["date"], refused[0]["row"]) == ("2026-08-29", "Team"), (
        "the refused cell is not Team at 2026-08-29"
    )
    demoted = [cell for cell in cells if cell["t3"]["outcome"] == "transfers_demoted"]
    assert len(demoted) == expected["contract_demoted"], "demotion count mismatch"
    assert all(cell["row"] == "Differentiation" for cell in demoted), (
        "a demoted cell is not Differentiation"
    )
    gradable = [cell for cell in cells if cell["t3"]["outcome"] != "refused"]
    assert len(gradable) == expected["contract_gradable"], "gradable count mismatch"

    by_date: dict[str, list[float]] = {}
    for cell in cells:
        by_date.setdefault(str(cell["date"]), []).append(float(cell["t0"]))
    for entry in freeze["dates"]:
        mean = sum(by_date[str(entry["id"])]) / len(by_date[str(entry["id"])])
        assert abs(mean - float(entry["t0_composite"])) < 0.05, (
            f"composite mismatch at {entry['id']}"
        )

    return {
        "census": census,
        "refused": [(str(c["date"]), str(c["row"])) for c in refused],
        "demoted": [(str(c["date"]), str(c["row"])) for c in demoted],
        "gradable": len(gradable),
    }


def _load_runner():
    spec = importlib.util.spec_from_file_location("temporal_grading_transfer_run", RUNNER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run() -> dict:
    freeze = load_json(FREEZE_PATH)
    recomputed = verify_fixture(freeze)

    runner = _load_runner()
    result = runner.run()
    assert result["all_success_conditions_met"], "runner success conditions unmet"
    assert result["stages"]["T2"]["census"] == recomputed["census"]["classes"], (
        "runner census disagrees with independent recomputation"
    )
    assert result["stages"]["T1"]["clean"] == recomputed["census"]["clean"], (
        "runner naive-clean count disagrees with independent recomputation"
    )
    assert result["stages"]["T3"]["gradable"] == recomputed["gradable"], (
        "runner gradable count disagrees with independent recomputation"
    )
    assert result["verdict"] == freeze["expected"]["verdict"], "verdict mismatch"

    return {
        "schema": "pulpo.temporal-grading-transfer.verification.v1",
        "freeze_sha256": digest(FREEZE_PATH),
        "census": recomputed["census"],
        "contract": {
            "gradable": recomputed["gradable"],
            "refused": recomputed["refused"],
            "demoted": recomputed["demoted"],
        },
        "verified": True,
        "verified_scope": [
            "frozen cell grid is exactly 7 rows x 3 dates with no duplicates",
            "divergence classification is consistent with the frozen deltas",
            "census recomputes independently to a=2, b=2, c=16, d=1 and naive clean 16/21",
            "no cell falls strictly between the +/-0.3 and +/-0.5 tolerances; at the inclusive +/-0.5 bound exactly the two |delta| = 0.5 boundary cells (Kernel and Team, 2026-08-29) transfer clean, for 18 of 21 — the frozen robustness wording overstated this and is corrected in REPORT.md",
            "exactly one refusal (Team, 2026-08-29) and it carries no grade",
            "exactly three demotions, all Differentiation",
            "every non-refused contract grade equals its T0 grade",
            "frozen composites match the row means",
            "runner output agrees with the independent recomputation",
            "declared authority effect remains none in the freeze and every stage",
        ],
        "remaining_boundary": [
            "the fixtures are one grader's reconstruction; verification proves internal consistency and reproducibility from the fixtures, not that a second grader would assign the same T1 values",
            "does not prove the underlying record was complete",
            "does not prove the three dates are representative",
            "an independent re-run by a second grader remains owed",
        ],
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
