"""Single source of truth for the NSL-KDD feature definition."""

COLS = ["duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
"wrong_fragment","urgent","hot","num_failed_logins","logged_in","num_compromised",
"root_shell","su_attempted","num_root","num_file_creations","num_shells",
"num_access_files","num_outbound_cmds","is_host_login","is_guest_login","count",
"srv_count","serror_rate","srv_serror_rate","rerror_rate","srv_rerror_rate",
"same_srv_rate","diff_srv_rate","srv_diff_host_rate","dst_host_count",
"dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
"dst_host_same_src_port_rate","dst_host_srv_diff_host_rate","dst_host_serror_rate",
"dst_host_srv_serror_rate","dst_host_rerror_rate","dst_host_srv_rerror_rate",
"label","difficulty"]

CATEGORICAL = ["protocol_type", "service", "flag"]
FEATURES = [c for c in COLS if c not in ("label", "difficulty")]


def validate_features(features: dict) -> list:
    """Return a list of problems with the features. An empty list means OK."""
    problems = []
    for name in FEATURES:
        if name not in features:
            problems.append(f"missing feature: {name}")
            continue
        value = features[name]
        if name in CATEGORICAL:
            if not isinstance(value, str):
                problems.append(f"{name} must be text")
        else:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                problems.append(f"{name} must be a number")
    return problems
