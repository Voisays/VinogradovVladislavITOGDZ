import requests
from typing import Optional

from logger import setup_logger

log = setup_logger(__name__)
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"


def check_ip(ip: str, api_key: str, timeout: int = 10) -> Optional[dict]:
    """Возвращает {'malicious': int, 'suspicious': int} или None при ошибке."""
    if not api_key:
        log.warning("VirusTotal API key не задан — пропускаю проверку %s", ip)
        return None

    headers = {"x-apikey": api_key}
    try:
        r = requests.get(VT_URL.format(ip=ip), headers=headers, timeout=timeout)
        if r.status_code == 429:
            log.warning("VirusTotal: превышен лимит запросов (429) для %s", ip)
            return None
        if r.status_code != 200:
            log.warning("VirusTotal: HTTP %s для %s", r.status_code, ip)
            return None

        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
        }
    except requests.RequestException as e:
        log.error("VirusTotal: ошибка запроса для %s: %s", ip, e)
        return None
