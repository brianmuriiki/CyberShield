from pathlib import Path

import joblib
import pandas as pd

from core.features.nslkdd import FEATURES

ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = ROOT / "ml" / "registry" / "randomforest_v1.joblib"


class Detector:
    def __init__(self, path: Path = MODEL_PATH):
        self.model = joblib.load(path)
        self.version = path.stem

    def attack_probability(self, features: dict) -> float:
        row = pd.DataFrame([features], columns=FEATURES)
        return float(self.model.predict_proba(row)[0][1])
