"""Threshold selection. Pure functions, unit-tested."""
import numpy as np

GRID = [round(float(x), 2) for x in np.arange(0.05, 1.0, 0.05)]
MAX_FALSE_ALARM_RATE = 0.05   # rate limiting is mild: tolerate 5% of normal traffic
MIN_BLOCK_PRECISION = 0.98    # blocking hurts real users: demand 98% precision
MIN_FLAGGED = 20              # ignore thresholds that flag almost nothing


def stats_at(y, p, t):
    y, p = np.asarray(y), np.asarray(p)
    flagged = p >= t
    tp = int((flagged & (y == 1)).sum())
    fp = int((flagged & (y == 0)).sum())
    fn = int((~flagged & (y == 1)).sum())
    tn = int((~flagged & (y == 0)).sum())
    return {
        "threshold": t,
        "flagged": tp + fp,
        "precision": tp / (tp + fp) if (tp + fp) else None,
        "recall": tp / (tp + fn) if (tp + fn) else 0.0,
        "false_alarm_rate": fp / (fp + tn) if (fp + tn) else 0.0,
    }


def choose_thresholds(y, p):
    rate = 0.95
    for t in GRID:
        if stats_at(y, p, t)["false_alarm_rate"] <= MAX_FALSE_ALARM_RATE:
            rate = t
            break

    block = 0.95
    block_target_met = False
    for t in GRID:
        s = stats_at(y, p, t)
        if (s["flagged"] >= MIN_FLAGGED and s["precision"] is not None
                and s["precision"] >= MIN_BLOCK_PRECISION):
            block = t
            block_target_met = True
            break

    block = min(max(block, round(rate + 0.1, 2)), 0.95)
    return {"rate_limit_from": rate, "block_from": block,
            "block_target_met": block_target_met}


def tier_report(y, p, rate, block):
    y, p = np.asarray(y), np.asarray(p)
    tiers = {
        "log": p < rate,
        "rate_limit": (p >= rate) & (p < block),
        "temp_block": p >= block,
    }
    n_normal, n_attack = int((y == 0).sum()), int((y == 1).sum())
    out = {}
    for name, mask in tiers.items():
        normal = int((mask & (y == 0)).sum())
        attack = int((mask & (y == 1)).sum())
        out[name] = {
            "normal": normal,
            "attack": attack,
            "share_of_normal": round(normal / n_normal, 4),
            "share_of_attacks": round(attack / n_attack, 4),
            "attack_share_in_tier": round(attack / (normal + attack), 4) if (normal + attack) else None,
        }
    return out
