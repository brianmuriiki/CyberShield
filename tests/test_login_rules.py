from core.detection.login_rules import score_login


def feats(failed, users):
    return {"window_seconds": 60, "attempts": failed, "failed": failed,
            "distinct_users_failed": users, "failure_ratio": 1.0}


def test_a_few_typos_are_not_an_attack():
    p, _ = score_login(feats(failed=3, users=1))
    assert p == 0.0


def test_many_failures_from_one_account_score_high():
    p, reasons = score_login(feats(failed=15, users=1))
    assert p >= 0.99 and reasons


def test_spraying_many_accounts_scores_high():
    p, reasons = score_login(feats(failed=8, users=8))
    assert p >= 0.8 and reasons
