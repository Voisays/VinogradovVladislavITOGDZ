from analysis.analyzer import analyze
from config import Config


def test_analyze_detects_frequent_ip():
    events = [{"src_ip": "10.0.0.1"} for _ in range(6)]
    cfg = Config(vt_api_key="", vulners_api_key="", dns_freq_threshold=5)
    threats = analyze(events, cfg)
    assert any(t["indicator"] == "10.0.0.1" for t in threats)
