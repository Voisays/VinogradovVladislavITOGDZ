import json
from collections import Counter
from typing import List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from logger import setup_logger

log = setup_logger(__name__)


def save_report(threats: List[dict], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(threats, f, ensure_ascii=False, indent=2)
    log.info("Отчёт сохранён: %s", path)


def plot_top_ips(threats: List[dict], path: str, top_n: int = 5) -> None:
    ips = [t for t in threats if t["type"] == "ip"]
    ips.sort(key=lambda t: t["risk_score"], reverse=True)
    ips = ips[:top_n]

    labels = [t["indicator"] for t in ips] or ["нет данных"]
    values = [t["risk_score"] for t in ips] or [0]

    plt.figure(figsize=(8, 5))
    plt.barh(labels, values, color="tomato")
    plt.xlabel("Risk score")
    plt.title(f"Топ-{top_n} IP по уровню риска")
    plt.gca().invert_yaxis()
    plt.tight_layout()
    plt.savefig(path, dpi=150)
    plt.close()
    log.info("График сохранён: %s", path)


def plot_risk_levels(threats: List[dict], path: str) -> None:
    levels = Counter(t["risk_level"] for t in threats)
    order = ["low", "medium", "high", "critical"]
    values = [levels.get(lvl, 0) for lvl in order]

    plt.figure(figsize=(7, 4))
    plt.bar(order, values, color=["#4caf50", "#ffc107", "#ff9800", "#f44336"])
    plt.title("Распределение угроз по уровням риска")
    plt.ylabel("Количество угроз")
    plt.tight_layout()
    plt.savefig(path, dpi=150)
    plt.close()
    log.info("График сохранён: %s", path)
