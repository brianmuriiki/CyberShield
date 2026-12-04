import json
from dataclasses import dataclass
from pathlib import Path

# Defaults, also used for the login rules (their scores are not calibrated).
MEDIUM_FROM = 20
HIGH_FROM = 80
BLOCK_MINUTES = 30
SIMULATION_MODE = True  # stays True until enforcement is tested in the lab

THRESHOLD_FILE = (Path(__file__).resolve().parents[2]
                  / "ml" / "registry" / "thresholds_randomforest_v1.json")


@dataclass
class Decision:
    risk_score: int      # 0-100
    level: str           # low / medium / high
    action: str          # log / rate_limit / temp_block
    block_minutes: int
    simulated: bool


def load_network_thresholds(path=THRESHOLD_FILE):
    """Return (medium_from, high_from) as scores 0-100, with safety clamps."""
    try:
        data = json.loads(Path(path).read_text())
        medium = round(float(data["rate_limit_from"]) * 100)
        high = round(float(data["block_from"]) * 100)
    except Exception:
        return MEDIUM_FROM, HIGH_FROM
    medium = min(max(medium, 5), 60)    # never rate-limit below 5% or above 60%
    high = min(max(high, 60), 99)       # never block below 60%
    if high < medium + 10:
        return MEDIUM_FROM, HIGH_FROM
    return medium, high


NETWORK_MEDIUM_FROM, NETWORK_HIGH_FROM = load_network_thresholds()


def decide(attack_probability: float, simulation_mode: bool = SIMULATION_MODE,
           medium_from: int = MEDIUM_FROM, high_from: int = HIGH_FROM) -> Decision:
    score = round(attack_probability * 100)
    if score < medium_from:
        return Decision(score, "low", "log", 0, simulation_mode)
    if score < high_from:
        return Decision(score, "medium", "rate_limit", 0, simulation_mode)
    return Decision(score, "high", "temp_block", BLOCK_MINUTES, simulation_mode)


def decide_network(attack_probability: float) -> Decision:
    """For the trained network model, using the tuned thresholds."""
    return decide(attack_probability, medium_from=NETWORK_MEDIUM_FROM,
                  high_from=NETWORK_HIGH_FROM)
