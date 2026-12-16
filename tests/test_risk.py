from analysis.risk import calculate_risk


def test_critical_level():
    r = calculate_risk(cvss=10.0, vt_malicious=10, freq=10)
    assert r.level == "critical"
    assert r.score >= 8.5


def test_low_level():
    r = calculate_risk(cvss=0.0, vt_malicious=0, freq=0)
    assert r.level == "low"
    assert r.score == 0.0
