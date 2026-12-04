import numpy as np

from core.response.policy import decide, load_network_thresholds
from ml.training.thresholds import choose_thresholds, tier_report


def test_choose_thresholds_respects_the_rules():
    y = np.array([0] * 200 + [1] * 200)
    p = np.concatenate([np.linspace(0, 0.4, 200), np.linspace(0.3, 1.0, 200)])
    chosen = choose_thresholds(y, p)
    assert chosen["rate_limit_from"] == 0.4
    assert chosen["rate_limit_from"] < chosen["block_from"] <= 0.95


def test_tier_report_counts_rows_in_each_tier():
    y = np.array([0, 0, 1, 1])
    p = np.array([0.1, 0.5, 0.5, 0.9])
    report = tier_report(y, p, 0.3, 0.8)
    assert report["log"]["normal"] == 1 and report["log"]["attack"] == 0
    assert report["rate_limit"]["normal"] == 1 and report["rate_limit"]["attack"] == 1
    assert report["temp_block"]["attack"] == 1


def test_decide_accepts_custom_thresholds():
    assert decide(0.50, medium_from=60, high_from=90).action == "log"
    assert decide(0.65, medium_from=60, high_from=90).action == "rate_limit"
    assert decide(0.95, medium_from=60, high_from=90).action == "temp_block"


def test_missing_or_broken_threshold_file_falls_back_to_defaults(tmp_path):
    assert load_network_thresholds(tmp_path / "missing.json") == (20, 80)
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert load_network_thresholds(bad) == (20, 80)


def test_extreme_thresholds_are_clamped(tmp_path):
    f = tmp_path / "t.json"
    f.write_text('{"rate_limit_from": 0.01, "block_from": 0.3}')
    assert load_network_thresholds(f) == (5, 60)
