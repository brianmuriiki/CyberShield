from core.response.policy import decide


def test_low_score_is_only_logged():
    d = decide(0.05)
    assert d.level == "low" and d.action == "log" and d.block_minutes == 0


def test_medium_score_is_rate_limited():
    d = decide(0.50)
    assert d.level == "medium" and d.action == "rate_limit"


def test_high_score_gets_temporary_block_with_expiry():
    d = decide(0.95)
    assert d.level == "high" and d.action == "temp_block" and d.block_minutes > 0


def test_everything_is_simulated_by_default():
    assert decide(0.99).simulated is True
