import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from xgboost import XGBClassifier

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

FAMILIES = {
    "DoS": ["back","land","neptune","pod","smurf","teardrop","apache2",
            "udpstorm","processtable","worm","mailbomb"],
    "Probe": ["satan","ipsweep","nmap","portsweep","mscan","saint"],
    "R2L": ["guess_passwd","ftp_write","imap","phf","multihop","warezmaster",
            "warezclient","spy","xlock","xsnoop","snmpguess","snmpgetattack",
            "httptunnel","sendmail","named"],
    "U2R": ["buffer_overflow","loadmodule","rootkit","perl","sqlattack",
            "xterm","ps"],
}
FAMILY_OF = {name: fam for fam, names in FAMILIES.items() for name in names}


def family(name):
    if name == "normal":
        return "normal"
    return FAMILY_OF.get(name, "OTHER")


def load(path):
    df = pd.read_csv(path, names=COLS)
    df["attack_name"] = df["label"]
    df["family"] = df["attack_name"].apply(family)
    df["label"] = (df["label"] != "normal").astype(int)
    return df


def make_pre():
    return ColumnTransformer(
        [("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL)],
        remainder="passthrough",
    )


def scores(y_true, pred):
    tp = int(((pred == 1) & (y_true == 1)).sum())
    fp = int(((pred == 1) & (y_true == 0)).sum())
    fn = int(((pred == 0) & (y_true == 1)).sum())
    tn = int(((pred == 0) & (y_true == 0)).sum())
    return {
        "accuracy": (tp + tn) / len(y_true),
        "precision": tp / (tp + fp) if (tp + fp) else 0.0,
        "recall": tp / (tp + fn) if (tp + fn) else 0.0,
        "false_alarm_rate": fp / (fp + tn),
        "missed": fn,
        "false_alarms": fp,
    }


print("Loading data...")
train = load("ml/data/KDDTrain+.txt")
test = load("ml/data/KDDTest+.txt")
print("Attack types not mapped to a family:",
      set(test["attack_name"]) - set(FAMILY_OF) - {"normal"} or "none")

X_train, y_train = train[FEATURES], train["label"]
X_test, y_test = test[FEATURES], test["label"].values

models = {
    "RandomForest": Pipeline([
        ("pre", make_pre()),
        ("clf", RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42)),
    ]),
    "XGBoost": Pipeline([
        ("pre", make_pre()),
        ("clf", XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                              n_jobs=-1, eval_metric="logloss", random_state=42)),
    ]),
}

THRESHOLDS = [0.5, 0.4, 0.3, 0.2, 0.1]
rows = []
probas = {}

for name, model in models.items():
    print(f"\nTraining {name}...")
    model.fit(X_train, y_train)
    proba = model.predict_proba(X_test)[:, 1]
    probas[name] = proba
    for thr in THRESHOLDS:
        pred = (proba >= thr).astype(int)
        s = scores(y_test, pred)
        rows.append({"model": name, "threshold": thr, **s})
    joblib.dump(model, f"ml/registry/{name.lower()}_v1.joblib")

table = pd.DataFrame(rows)
for col in ["accuracy", "precision", "recall", "false_alarm_rate"]:
    table[col] = table[col].round(3)

print("\n=== Threshold trade-off (test file) ===")
print("recall = share of attacks caught | false_alarm_rate = share of normal flagged")
print(table.to_string(index=False))

print("\n=== Recall by attack family ===")
for name in models:
    for thr in (0.5, 0.3):
        pred = (probas[name] >= thr).astype(int)
        t = test.copy()
        t["pred"] = pred
        fam = t[t["label"] == 1].groupby("family")["pred"].agg(["mean", "count"])
        fam.columns = ["recall", "count"]
        fam["recall"] = fam["recall"].round(3)
        print(f"\n{name} at threshold {thr}:")
        print(fam.to_string())

print("\nDone. Models saved in ml/registry/")
