from dataclasses import dataclass
from typing import Optional

CVSS_WEIGHT = 0.6
VT_WEIGHT = 0.25
FREQ_WEIGHT = 0.15
FREQ_NORM = 10  # нормализующий делитель частоты


@dataclass
class RiskResult:
    score: float
    level: str


def calculate_risk(cvss: float = 0.0, vt_malicious: int = 0, freq: int = 0) -> RiskResult:
    """
    Формула: score = 0.6*CVSS + 0.25*min(vt_malicious, 10)*10/10 + 0.15*min(freq/FREQ_NORM, 1)*10
    Итог ограничен [0, 10].

    Уровни:
      >= 8.5  — critical
      >= 6.0  — high
      >= 3.0  — medium
      < 3.0   — low
    """
    cvss_component = CVSS_WEIGHT * max(0.0, min(cvss, 10.0))
    vt_component = VT_WEIGHT * min(vt_malicious, 10)
    freq_component = FREQ_WEIGHT * min(freq / FREQ_NORM, 1.0) * 10.0

    score = round(cvss_component + vt_component + freq_component, 2)

    if score >= 8.5:
        level = "critical"
    elif score >= 6.0:
        level = "high"
    elif score >= 3.0:
        level = "medium"
    else:
        level = "low"

    return RiskResult(score=score, level=level)
