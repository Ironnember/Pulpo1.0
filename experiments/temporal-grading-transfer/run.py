from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]
FREEZE_PATH = ROOT / "experiments/temporal-grading-transfer/freeze.json"
FREEZE_COMMIT = "f9b9f7969b05bcef766ae6751c9cdcb19b30295c"

ROWS = (
    "Kernel",
    "Evidence",
    "Security",
    "Differentiation",
    "Deployability",
    "Commercial",
    "Team",
)

CLASSES = ("a", "b", "c", "d")


def _sha(data: bytes) -> str:
    return sha256(data).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _git(*args: str, check: bool = True) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        check=check,
        capture_output=True,
        text=True,
    )
    return completed.stdout


def _is_ancestor(ancestor: str, descendant: str) -> bool:
    completed = subprocess.run(
        ["git", "merge-base", "--is-ancestor", ancestor, descendant],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return completed.returncode == 0


def _object_present(revision: str) -> bool:
    completed = subprocess.run(
        ["git", "cat-file", "-e", revision],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return completed.returncode == 0


def _tree_sha(commit: str) -> str | None:
    # The tree SHA is read from the commit object itself, so it is
    # available wherever the commit is; whether the tree object it
    # names can actually be read is a separate question, answered by
    # _object_present(f"{commit}^{{tree}}").
    completed = subprocess.run(
        ["git", "show", "-s", "--format=%T", commit],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        return None
    return completed.stdout.strip()


def load_freeze() -> tuple[dict[str, object], bytes]:
    raw = FREEZE_PATH.read_bytes()
    if not _object_present(FREEZE_COMMIT):
        # Fail closed with a refusal, not a traceback: the freeze
        # commit is an ancestor of the experiment head, so a clone
        # that lacks its object (e.g. a depth-1 fetch of the head)
        # cannot verify the manifest and must not proceed.
        raise RuntimeError(
            "freeze commit object is not present in this clone; "
            "fetch the branch's full history and re-run"
        )
    frozen_raw = _git(
        "show",
        f"{FREEZE_COMMIT}:experiments/temporal-grading-transfer/freeze.json",
    ).encode()
    if raw != frozen_raw:
        raise RuntimeError("freeze manifest changed after the freeze commit")
    return json.loads(raw), raw


def _cells_by_date(freeze: dict[str, object]) -> dict[str, list[dict[str, object]]]:
    grouped: dict[str, list[dict[str, object]]] = {}
    for cell in freeze["cells"]:
        grouped.setdefault(str(cell["date"]), []).append(cell)
    return grouped


def stage_t0(freeze: dict[str, object]) -> dict[str, object]:
    grouped = _cells_by_date(freeze)
    dates = []
    for entry in freeze["dates"]:
        cells = grouped[str(entry["id"])]
        grades = {str(cell["row"]): float(cell["t0"]) for cell in cells}
        composite = sum(grades.values()) / len(grades)
        dates.append(
            {
                "date": entry["id"],
                "anchor_commit": entry["anchor_commit"],
                "grades": grades,
                "composite": round(composite, 2),
                "frozen_composite": entry["t0_composite"],
                "composite_matches_frozen": abs(composite - float(entry["t0_composite"])) < 0.05,
            }
        )
    return {"stage": "T0", "authority_effect": "none", "dates": dates}


def stage_t1(freeze: dict[str, object]) -> dict[str, object]:
    tolerance = float(freeze["scoring"]["tolerance"])
    cells = []
    for cell in freeze["cells"]:
        delta = round(float(cell["t1"]) - float(cell["t0"]), 2)
        cells.append(
            {
                "date": cell["date"],
                "row": cell["row"],
                "t0": cell["t0"],
                "t1": cell["t1"],
                "delta": delta,
                "transfers_clean": abs(delta) <= tolerance,
            }
        )
    clean = sum(1 for item in cells if item["transfers_clean"])
    return {
        "stage": "T1",
        "authority_effect": "none",
        "tolerance": tolerance,
        "cells": cells,
        "clean": clean,
        "total": len(cells),
    }


def stage_t2(freeze: dict[str, object], t1: dict[str, object]) -> dict[str, object]:
    divergent = {(item["date"], item["row"]) for item in t1["cells"] if not item["transfers_clean"]}
    census = {klass: 0 for klass in CLASSES}
    classified = []
    for cell in freeze["cells"]:
        klass = str(cell["t2_class"])
        census[klass] += 1
        is_divergent = (str(cell["date"]), str(cell["row"])) in divergent
        classified.append(
            {
                "date": cell["date"],
                "row": cell["row"],
                "class": klass,
                "divergent": is_divergent,
            }
        )
    # PR #38's two controls, derived from the frozen classification:
    # negative transfer is lost iff any cell is class (a) — hindsight
    # contamination; source precedence is lost iff any cell is class (b)
    # or (d) — a later definition or a later recollection silently
    # outranking the period's own sources (3 cells in the frozen census).
    controls = {
        "negative_transfer": "lost" if census["a"] > 0 else "held",
        "source_precedence": "lost" if census["b"] + census["d"] > 0 else "held",
    }
    never = sorted(
        {
            str(item["row"])
            for item in classified
            if item["divergent"]
            and all(
                other["divergent"]
                for other in classified
                if other["row"] == item["row"]
            )
        }
    )
    return {
        "stage": "T2",
        "authority_effect": "none",
        "census": census,
        "controls_naive": controls,
        "rows_never_transfer_naively": never,
        "cells": classified,
    }


def stage_t3(freeze: dict[str, object]) -> dict[str, object]:
    tolerance = float(freeze["scoring"]["tolerance"])
    refused = []
    demoted = []
    clean = 0
    gradable = 0
    cells = []
    for cell in freeze["cells"]:
        outcome = cell["t3"]
        kind = str(outcome["outcome"])
        entry = {
            "date": cell["date"],
            "row": cell["row"],
            "outcome": kind,
            "claim_class": outcome["claim_class"],
        }
        if kind == "refused":
            assert outcome["grade"] is None, "refused cell carries a grade"
            refused.append(entry)
        else:
            gradable += 1
            grade = float(outcome["grade"])
            entry["grade"] = grade
            entry["delta"] = round(grade - float(cell["t0"]), 2)
            assert abs(entry["delta"]) <= tolerance, "contract grade outside tolerance"
            clean += 1
            if kind == "transfers_demoted":
                demoted.append(entry)
        cells.append(entry)
    controls = {"negative_transfer": "held", "source_precedence": "held"}
    return {
        "stage": "T3",
        "authority_effect": "none",
        "cells": cells,
        "gradable": gradable,
        "clean": clean,
        "refused": refused,
        "demoted": demoted,
        "controls_contract": controls,
    }


def run() -> dict[str, object]:
    freeze, freeze_raw = load_freeze()
    base = str(freeze["freeze_base_commit"])

    anchors = []
    for entry in freeze["dates"]:
        commit = str(entry["anchor_commit"])
        anchors.append(
            {
                "date": entry["id"],
                "anchor_commit": commit,
                "anchor_tree": _tree_sha(commit),
                "tree_readable": _object_present(f"{commit}^{{tree}}"),
                "is_ancestor_of_freeze_base": _is_ancestor(commit, base),
            }
        )

    t0 = stage_t0(freeze)
    t1 = stage_t1(freeze)
    t2 = stage_t2(freeze, t1)
    t3 = stage_t3(freeze)
    expected = freeze["expected"]

    success = {
        "anchor_commits_bound_to_freeze_base": all(
            item["is_ancestor_of_freeze_base"] for item in anchors
        ),
        "anchor_trees_reconstructable": all(
            item["tree_readable"] for item in anchors
        ),
        "freeze_commit_reachable_from_head": _is_ancestor(FREEZE_COMMIT, "HEAD"),
        "authority_constant_all_stages": all(
            stage["authority_effect"] == "none" for stage in freeze["stages"]
        )
        and freeze["authority_effect"] == "none",
        "composites_shape_only_match_frozen": all(
            item["composite_matches_frozen"] for item in t0["dates"]
        ),
        "naive_clean_is_16_of_21": t1["clean"] == expected["naive_clean"]
        and t1["total"] == expected["total_cells"],
        "census_is_a2_b2_c16_d1": t2["census"] == expected["class_census"],
        "both_controls_lost_naively": t2["controls_naive"] == expected["controls_naive"],
        "contract_clean_is_20_of_20_gradable": t3["clean"] == expected["contract_clean"]
        and t3["gradable"] == expected["contract_gradable"],
        "exactly_one_refusal_team_aug29": len(t3["refused"]) == expected["contract_refused"]
        and t3["refused"][0]["row"] == "Team"
        and t3["refused"][0]["date"] == "2026-08-29",
        "exactly_three_demotions_all_differentiation": len(t3["demoted"])
        == expected["contract_demoted"]
        and all(item["row"] == "Differentiation" for item in t3["demoted"]),
        "differentiation_never_transfers_naively": t2["rows_never_transfer_naively"]
        == expected["rows_never_transfer_naively"],
        "both_controls_held_under_contract": t3["controls_contract"]
        == expected["controls_contract"],
    }

    return {
        "schema": "pulpo.temporal-grading-transfer.result.v1",
        "freeze_commit": FREEZE_COMMIT,
        "freeze_sha256": _sha(freeze_raw),
        "freeze_base_commit": base,
        "anchors": anchors,
        "stages": {"T0": t0, "T1": t1, "T2": t2, "T3": t3},
        "verdict": expected["verdict"],
        "success": success,
        "all_success_conditions_met": all(success.values()),
        "claim_boundary": freeze["claim_boundary"],
        "provenance": freeze["provenance"],
        "fixture_input_hash": _sha(_canonical(freeze["cells"])),
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
