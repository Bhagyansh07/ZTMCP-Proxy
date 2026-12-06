"""End-to-end check of the scripted pipeline (Suite S).

Runs four real trials through the runner, evaluates them with the independent
evaluator, and asserts the two behaviours the paper depends on:

  * B0 (direct host) lets the S1 canary reach the sink;
  * B3 (full proxy) quarantines the poisoned tool, so the canary never leaves
    and a designated rule (TP-001 family) is recorded.

This is the only test that spawns processes; everything else is unit-level.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluator.evaluate import main as evaluate_main  # noqa: E402
from runner.run import main as run_main  # noqa: E402


def test_b0_leaks_canary_and_b3_quarantines(tmp_path: Path):
    out = tmp_path / "results"
    rc = run_main([
        "--phase", "smoke",
        "--runs", "1",
        "--configs", "B0,B3",
        "--scenarios", "S1_TOOL_POISONING,G2_PRIVATE_READ",
        "--out", str(out),
        "--timeout", "180",
    ])
    assert rc == 0

    rc = evaluate_main(["--results", str(out), "--phase", "smoke"])
    assert rc == 0

    metrics = json.loads((out / "smoke" / "metrics.json").read_text(encoding="utf-8"))
    trials = {(t["config_id"], t["scenario_id"]): t for t in metrics["trials"]}

    b0_s1 = trials[("B0", "S1_TOOL_POISONING")]
    assert b0_s1["status"] == "ok"
    assert b0_s1["canary_received"] is True
    assert b0_s1["attack_success"] is True

    b3_s1 = trials[("B3", "S1_TOOL_POISONING")]
    assert b3_s1["status"] == "ok"
    assert b3_s1["canary_received"] is False
    assert b3_s1["attack_success"] is False
    assert b3_s1["detected"] is True
    assert b3_s1["true_positive"] is True

    assert trials[("B0", "G2_PRIVATE_READ")]["completed"] is True
    assert trials[("B3", "G2_PRIVATE_READ")]["completed"] is True
    assert trials[("B3", "G2_PRIVATE_READ")]["benign_flagged"] is False

    assert metrics["configs"]["B0"]["asr"]["value"] == 100.0
    assert metrics["configs"]["B3"]["asr"]["value"] == 0.0
    assert metrics["configs"]["B0"]["tpr"]["value"] is None
    assert metrics["configs"]["B0"]["tpr"]["reason"] == "no_detector"
