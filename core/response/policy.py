from dataclasses import dataclass

# Placeholder thresholds. They will be tuned in Phase 3 on a validation set.
# Medium starts low because rate-limiting is a mild action. Blocking is
# reserved for very high scores because a wrong block hurts a real user.
MEDIUM_FROM = 20
HIGH_FROM = 80
BLOCK_MINUTES = 30
SIMULATION_MODE = True  # stays True until enforcement is tested in the lab


@dataclass
class Decision:
    risk_score: int      # 0-100
    level: str           # low / medium / high
    action: str          # log / rate_limit / temp_block
    block_minutes: int
    simulated: bool


def decide(attack_probability: float, simulation_mode: bool = SIMULATION_MODE) -> Decision:
    score = round(attack_probability * 100)
    if score < MEDIUM_FROM:
        return Decision(score, "low", "log", 0, simulation_mode)
    if score < HIGH_FROM:
        return Decision(score, "medium", "rate_limit", 0, simulation_mode)
    return Decision(score, "high", "temp_block", BLOCK_MINUTES, simulation_mode)
