"""Audit archived result consistency without training models or reading pickle files."""
import json
from pathlib import Path
import math

ROOT = Path(__file__).resolve().parents[1] / "ghostscan_stage2" / "results"

def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))

def summarize():
    final = read("final_v2.json")
    ab = read("exp05_fixes.json")["A+B"]["cv"]
    rf = read("exp07b_block_ml_merged.json")["RF"]
    assert math.isclose(final["threshold"], ab["th"])
    assert 0 <= rf["cv"]["fpr"] <= 1
    result = {"development_only": True, "rounds": {}}
    for name in ("lab1", "lab2"):
        rows = final[name]
        assert rows
        for row in rows.values():
            assert 0 <= row["flagged"] <= row["blocks"]
            assert (row["first_alert_s"] is not None) == (row["flagged"] > 0)
            if row["first_alert_s"] is not None:
                assert row["first_alert_s"] >= 0
        benign = final["benign_fa"]
        assert 0 <= benign[name] <= benign[name + "_blocks"]
        result["rounds"][name] = {
            "detected_runs": sum(x["flagged"] > 0 for x in rows.values()),
            "total_runs": len(rows),
            "false_alarm_blocks": benign[name],
            "benign_blocks": benign[name + "_blocks"],
        }
    result["rf_operating_points"] = {"exp05_exp06": ab, "exp07b": rf["cv"]}
    result["threshold_discrepancy"] = not math.isclose(ab["th"], rf["cv"]["th"])
    result["independent_validation_verified"] = False
    return result

if __name__ == "__main__":
    print(json.dumps(summarize(), indent=2))
