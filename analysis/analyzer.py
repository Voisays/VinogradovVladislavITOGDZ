from collections import Counter
from typing import List

from analysis.risk import calculate_risk
from logger import setup_logger
from sources.virustotal import check_ip
from sources.vulners import search_vulns

log = setup_logger(__name__)

# Имитация оценки, если API-ключи не заданы (по severity из Suricata)
SEVERITY_CVSS = {1: 10.0, 2: 6.5, 3: 3.0, 4: 0.0}
SEVERITY_VT = {1: 10, 2: 4, 3: 1, 4: 0}


def analyze(events: List[dict], config) -> List[dict]:
    threats = []
    ip_counter = Counter()
    signature_counter = Counter()
    ip_severity = {}
    sig_severity = {}

    for e in events:
        src = e.get("src_ip")
        if src:
            ip_counter[src] += 1

        if e.get("event_type") == "alert":
            alert = e.get("alert", {})
            sig = alert.get("signature")
            sev = int(alert.get("severity", 3))
            if sig:
                signature_counter[sig] += 1
                sig_severity[sig] = min(sig_severity.get(sig, sev), sev)
            if src:
                ip_severity[src] = min(ip_severity.get(src, sev), sev)

    # IP: логи Suricata + VirusTotal
    for ip, freq in ip_counter.most_common():
        vt = check_ip(ip, config.vt_api_key)
        if vt is not None:
            vt_malicious = vt.get("malicious", 0)
        else:
            vt_malicious = SEVERITY_VT.get(ip_severity.get(ip, 4), 0)

        if vt_malicious >= config.vt_malicious_threshold or freq >= config.dns_freq_threshold:
            cvss_fb = SEVERITY_CVSS.get(ip_severity.get(ip, 4), 0.0) if vt is None else 0.0
            risk = calculate_risk(cvss=cvss_fb, vt_malicious=vt_malicious, freq=freq)
            threats.append({
                "type": "ip",
                "indicator": ip,
                "frequency": freq,
                "vt_malicious": vt_malicious,
                "risk_score": risk.score,
                "risk_level": risk.level,
                "source": "suricata+virustotal",
            })

    # Сигнатуры: логи Suricata + Vulners
    for sig, freq in signature_counter.most_common():
        query = sig.split()[1] if len(sig.split()) > 1 else sig
        vulns = search_vulns(query, config.vulners_api_key)
        if vulns:
            max_cvss = max((v["cvss"] for v in vulns), default=0.0)
        else:
            max_cvss = SEVERITY_CVSS.get(sig_severity.get(sig, 4), 0.0)

        vt_proxy = SEVERITY_VT.get(sig_severity.get(sig, 4), 0)
        if (max_cvss >= config.cvss_threshold
                or freq >= config.dns_freq_threshold
                or vt_proxy >= config.vt_malicious_threshold):
            risk = calculate_risk(cvss=max_cvss, vt_malicious=vt_proxy, freq=freq)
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
