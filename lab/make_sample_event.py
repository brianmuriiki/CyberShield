"""Usage: python lab/make_sample_event.py <label> [occurrence]
Example: python lab/make_sample_event.py neptune"""
import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.features.nslkdd import COLS, FEATURES  # noqa: E402

label = sys.argv[1] if len(sys.argv) > 1 else "normal"
occurrence = int(sys.argv[2]) if len(sys.argv) > 2 else 0

df = pd.read_csv(ROOT / "ml" / "data" / "KDDTest+.txt", names=COLS)
matches = df[df["label"] == label]
if matches.empty:
    sys.exit(f"No rows with label '{label}'")

row = matches.iloc[[occurrence]][FEATURES]
features = json.loads(row.to_json(orient="records"))[0]
event = {"system_id": "demo_site", "source_ip": "192.0.2.45", "features": features}

print(f"(true label: {label})", file=sys.stderr)
print(json.dumps(event, indent=2))
EOFcat > lab/make_sample_event.py << 'EOF'
"""Usage: python lab/make_sample_event.py <label> [occurrence]
Example: python lab/make_sample_event.py neptune"""
import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.features.nslkdd import COLS, FEATURES  # noqa: E402

label = sys.argv[1] if len(sys.argv) > 1 else "normal"
occurrence = int(sys.argv[2]) if len(sys.argv) > 2 else 0

df = pd.read_csv(ROOT / "ml" / "data" / "KDDTest+.txt", names=COLS)
matches = df[df["label"] == label]
if matches.empty:
    sys.exit(f"No rows with label '{label}'")

row = matches.iloc[[occurrence]][FEATURES]
features = json.loads(row.to_json(orient="records"))[0]
event = {"system_id": "demo_site", "source_ip": "192.0.2.45", "features": features}

print(f"(true label: {label})", file=sys.stderr)
print(json.dumps(event, indent=2))
