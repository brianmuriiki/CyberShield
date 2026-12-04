import json
import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, precision_score, recall_score)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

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


def load(path):
    df = pd.read_csv(path, names=COLS)
    df["attack_name"] = df["label"]                    # keep the original name
    df["label"] = (df["label"] != "normal").astype(int)  # 0 = normal, 1 = attack
    return df


print("Loading data...")
train = load("ml/data/KDDTrain+.txt")
test = load("ml/data/KDDTest+.txt")

X_train, y_train = train[FEATURES], train["label"]
X_test, y_test = test[FEATURES], test["label"]

pre = ColumnTransformer(
    [("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL)],
    remainder="passthrough",
)
model = Pipeline([
    ("pre", pre),
    ("clf", RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42)),
])

print("Training (this can take 1-3 minutes)...")
model.fit(X_train, y_train)

print("Predicting on the test file...")
pred = model.predict(X_test)

print("\n=== Overall results (test file) ===")
print(classification_report(y_test, pred, target_names=["normal", "attack"]))

print("Confusion matrix (rows = truth, columns = prediction):")
print("              pred normal   pred attack")
cm = confusion_matrix(y_test, pred)
print("true normal  ", cm[0][0], "      ", cm[0][1])
print("true attack  ", cm[1][0], "      ", cm[1][1])

# How well do we catch each attack type, and was it seen in training?
test["pred"] = pred
seen = set(train["attack_name"])
attacks = test[test["label"] == 1]
by_attack = attacks.groupby("attack_name")["pred"].agg(["mean", "count"])
by_attack.columns = ["recall", "count"]
by_attack["seen_in_training"] = by_attack.index.isin(seen)
by_attack = by_attack.sort_values("recall")

print("\n=== Attack types we catch WORST (test file) ===")
print(by_attack.head(15).to_string())
print("\n=== Attack types we catch BEST (test file) ===")
print(by_attack.tail(8).to_string())

print("\nAverage recall on attack types seen in training:",
      round(by_attack[by_attack.seen_in_training]["recall"].mean(), 3))
print("Average recall on attack types NEVER seen in training:",
      round(by_attack[~by_attack.seen_in_training]["recall"].mean(), 3))

# Save the model and its metrics
joblib.dump(model, "ml/registry/baseline_rf_v1.joblib")
metrics = {
    "model": "baseline_rf_v1",
    "dataset": "NSL-KDD",
    "accuracy": round(accuracy_score(y_test, pred), 4),
    "attack_precision": round(precision_score(y_test, pred), 4),
    "attack_recall": round(recall_score(y_test, pred), 4),
}
with open("ml/registry/baseline_rf_v1_metrics.json", "w") as f:
    json.dump(metrics, f, indent=2)
print("\nSaved model and metrics:", metrics)
