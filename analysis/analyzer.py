from collections import Counter
from typing import Dict, List

from analysis.risk import calculate_risk
from logger import setup_logger
from sources.virustotal import check_ip
from sources.vulners import search_vulns

log = setup_logger(__name__)


def analyze(events: List[dict], config) -> List[dict]:
    """
    Корреляция:
      1) считаем частоту src_ip по событиям Suricata;
      2) для топ-N IP дергаем VirusTotal;
      3) для сигнатур алертов ищем уязвимости в Vulners;
      4) считаем risk score и уровень;
      5) реагируем по уровню (реакция — в main.py).
    """
    threats: List[dict] = []
    ip_counter = Counter()
    signature_counter = Counter()

    for e in events:
        src = e.get("src_ip")
        if src:
            ip_counter[src] += 1
        if e.get("event_type") == "alert":
            sig = e.get("alert", {}).get("signature")
            if sig:
                signature_counter[sig] += 1

    # ---- IP-угрозы (логи + VirusTotal) ----
    for ip, freq in ip_counter.most_common():
        vt = check_ip(ip, config.vt_api_key)
        vt_malicious = vt.get("malicious", 0) if vt else 0

        # если IP встречается часто или VT считает его вредоносным — это угроза
        if vt_malicious >= config.vt_malicious_threshold or freq >= config.dns_freq_threshold:
            risk = calculate_risk(cvss=0.0, vt_malicious=vt_malicious, freq=freq)
            threats.append({
                "type": "ip",
                "indicator": ip,
                "frequency": freq,
                "vt_malicious": vt_malicious,
                "risk_score": risk.score,
                "risk_level": risk.level,
                "source": "suricata+virustotal",
            })

    # ---- Сигнатуры (логи + Vulners) ----
    for sig, freq in signature_counter.most_common():
        # запрос по первому слову сигнатуры (например, 'ET MALWARE ...' -> 'malware')
        query = sig.split()[1] if len(sig.split()) > 1 else sig
        vulns = search_vulns(query, config.vulners_api_key)
        max_cvss = max((v["cvss"] for v in vulns), default=0.0)

        if max_cvss >= config.cvss_threshold or freq >= config.dns_freq_threshold:
            risk = calculate_risk(cvss=max_cvss, vt_malicious=0, freq=freq)
            threats.append({
                "type": "signature",
                "indicator": sig,
                "frequency": freq,
                "max_cvss": max_cvss,
                "risk_score": risk.score,
                "risk_level": risk.level,
                "source": "suricata+vulners",
            })

    threats.sort(key=lambda t: t["risk_score"], reverse=True)
    log.info("Найдено угроз: %d", len(threats))
    return threats
