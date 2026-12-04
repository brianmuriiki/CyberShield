import pandas as pd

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

train = pd.read_csv("ml/data/KDDTrain+.txt", names=COLS)
test = pd.read_csv("ml/data/KDDTest+.txt", names=COLS)

print("Train shape:", train.shape, "| Test shape:", test.shape)
print("\nMissing values in train:", train.isna().sum().sum())

print("\nTop 10 labels in train:")
print(train["label"].value_counts().head(10))

print("\nNormal vs attack (train):")
print((train["label"] == "normal").value_counts(normalize=True))

print("\nLabels in test but NOT in train:")
print(set(test["label"]) - set(train["label"]))

print("\nCategorical columns:")
for c in ["protocol_type", "service", "flag"]:
    print(c, "->", train[c].nunique(), "unique values")
