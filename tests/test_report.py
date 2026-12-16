import json
from reports.report import save_report, plot_risk_levels, plot_top_ips


def test_save_report(tmp_path):
    threats = [{"type": "ip", "indicator": "1.1.1.1", "risk_score": 9.0, "risk_level": "critical"}]
    out = tmp_path / "report.json"
    save_report(threats, str(out))
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data[0]["indicator"] == "1.1.1.1"


def test_plots_created(tmp_path):
    threats = [{"type": "ip", "indicator": "1.1.1.1", "risk_score": 9.0, "risk_level": "critical"}]
    p1 = tmp_path / "top_ips.png"
    p2 = tmp_path / "risk_levels.png"
    plot_top_ips(threats, str(p1))
    plot_risk_levels(threats, str(p2))
    assert p1.exists() and p2.exists()
