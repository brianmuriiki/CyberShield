from core.features.windows import LoginWindow

KEY = ("tenant_a", "site", "203.0.113.5")


def test_counts_failures_inside_window():
    w = LoginWindow(window_seconds=60)
    for i in range(5):
        f = w.record(KEY, "admin", False, now=100 + i)
    assert f["attempts"] == 5 and f["failed"] == 5 and f["failure_ratio"] == 1.0


def test_old_events_expire():
    w = LoginWindow(window_seconds=60)
    for i in range(5):
        w.record(KEY, "admin", False, now=100 + i)
    f = w.record(KEY, "admin", False, now=300)
    assert f["attempts"] == 1


def test_sources_and_tenants_are_isolated():
    w = LoginWindow(window_seconds=60)
    for i in range(5):
        w.record(("tenant_a", "site", "203.0.113.5"), "admin", False, now=100 + i)
    f = w.record(("tenant_b", "site", "203.0.113.5"), "admin", False, now=106)
    assert f["attempts"] == 1


def test_distinct_accounts_are_counted():
    w = LoginWindow(window_seconds=60)
    for i, name in enumerate(["a", "b", "c", "a"]):
        f = w.record(KEY, name, False, now=100 + i)
    assert f["distinct_users_failed"] == 3
