"""Rule-based baseline for login attacks. To be replaced by a trained model
once labelled login data exists."""


def score_login(f: dict):
    """Return (attack_probability 0-1, list of human-readable reasons)."""
    reasons = []

    # Brute force: many failures from one source (first 3 are forgiven).
    failed_part = min(max(0, f["failed"] - 3) / 12, 1.0)
    if failed_part > 0:
        reasons.append(f"{f['failed']} failed logins in the last {f['window_seconds']} seconds")

    # Password spraying: failures spread across many different accounts.
    spray_part = 0.0
    if f["failed"] >= 5:
        spray_part = min(f["distinct_users_failed"] / 8, 1.0) * 0.9
        if spray_part > 0.5:
            reasons.append(f"failed logins against {f['distinct_users_failed']} different accounts")

    return max(failed_part, spray_part), reasons
