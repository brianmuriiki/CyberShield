"""Choose thresholds on one half of KDDTest+, then check them on the other half."""
import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.features.nslkdd import COLS, FEATURES  # noqa: E402
from ml.training.thresholds import (GRID, choose_thresholds, stats_at,  # noqa: E402
                                    tier_report)

print("Loading test file and model...")
test = pd.read_csv(ROOT / "ml" / "data" / "KDDTest+.txt", names=COLS)
y = (test["label"] != "normal").astype(int).values
model = joblib.load(ROOT / "ml" / "registry" / "randomforest_v1.joblib")
p = model.predict_proba(test[FEATURES])[:, 1]

cal_idx, fin_idx = train_test_split(
    list(range(len(test))), test_size=0.5, stratify=y, random_state=42)
y_cal, p_cal = y[cal_idx], p[cal_idx]
y_fin, p_fin = y[fin_idx], p[fin_idx]
print(f"Calibration half: {len(cal_idx)} rows | Final half: {len(fin_idx)} rows")

print("\n=== Calibration half: every threshold ===")
print("threshold  flagged  precision  recall  false_alarm_rate")
for t in GRID:
    s = stats_at(y_cal, p_cal, t)
    prec = "-" if s["precision"] is None else f"{s['precision']:.3f}"
    print(f"{t:9.2f} {s['flagged']:8d} {prec:>10} {s['recall']:7.3f} {s['false_alarm_rate']:17.3f}")

chosen = choose_thresholds(y_cal, p_cal)
rate, block = chosen["rate_limit_from"], chosen["block_from"]
print("\nChosen on the calibration half:", chosen)
if not chosen["block_target_met"]:
    print("WARNING: no threshold reached the block precision target; block_from is a fallback, not evidence.")


def show(title, yy, pp, r, b):
    print(f"\n=== {title}: rate_limit from {r}, block from {b} ===")
    print("tier         normal  attack  %of_normal  %of_attacks  attack_share_in_tier")
    report = tier_report(yy, pp, r, b)
    for name, row in report.items():
        share = "-" if row["attack_share_in_tier"] is None else f"{row['attack_share_in_tier']:.3f}"
        print(f"{name:<12} {row['normal']:7d} {row['attack']:7d} "
              f"{row['share_of_normal'] * 100:10.1f} {row['share_of_attacks'] * 100:12.1f} {share:>21}")
    return report


show("CALIBRATION half, chosen thresholds", y_cal, p_cal, rate, block)
final_report = show("FINAL half (untouched), chosen thresholds", y_fin, p_fin, rate, block)
show("FINAL half, old placeholder thresholds", y_fin, p_fin, 0.2, 0.8)

out = {
    "model": "randomforest_v1",
    "rate_limit_from": rate,
    "block_from": block,
    "block_precision_target_met": chosen["block_target_met"],
    "calibrated_on": "KDDTest+ stratified half A (random_state=42)",
    "rules": {"max_false_alarm_rate_for_rate_limit": 0.05,
              "min_precision_for_block": 0.98},
    "final_half_report": final_report,
}
path = ROOT / "ml" / "registry" / "thresholds_randomforest_v1.json"
path.write_text(json.dumps(out, indent=2))
print("\nSaved", path)
