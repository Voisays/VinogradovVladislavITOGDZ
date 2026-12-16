import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # dotenv не обязателен, переменные можно задать в окружении


def _get_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).lower() in ("1", "true", "yes", "on")


@dataclass
class Config:
    vt_api_key: str = field(default_factory=lambda: os.getenv("VT_API_KEY", ""))
    vulners_api_key: str = field(default_factory=lambda: os.getenv("VULNERS_API_KEY", ""))
    suricata_log_path: str = field(default_factory=lambda: os.getenv("SURICATA_LOG_PATH", "data/suricata_eve.json"))
    report_path: str = field(default_factory=lambda: os.getenv("REPORT_PATH", "output/report.json"))
    graph_top_ips: str = field(default_factory=lambda: os.getenv("GRAPH_TOP_IPS", "output/top_ips.png"))
    graph_risk_levels: str = field(default_factory=lambda: os.getenv("GRAPH_RISK_LEVELS", "output/risk_levels.png"))
    cvss_threshold: float = field(default_factory=lambda: float(os.getenv("CVSS_THRESHOLD", "7.0")))
    dns_freq_threshold: int = field(default_factory=lambda: int(os.getenv("DNS_FREQ_THRESHOLD", "5")))
    vt_malicious_threshold: int = field(default_factory=lambda: int(os.getenv("VT_MALICIOUS_THRESHOLD", "3")))
    telegram_bot_token: str = field(default_factory=lambda: os.getenv("TELEGRAM_BOT_TOKEN", ""))
    telegram_chat_id: str = field(default_factory=lambda: os.getenv("TELEGRAM_CHAT_ID", ""))

    def ensure_dirs(self) -> None:
        for p in (self.report_path, self.graph_top_ips, self.graph_risk_levels):
            Path(p).parent.mkdir(parents=True, exist_ok=True)


def get_config() -> Config:
    return Config()
