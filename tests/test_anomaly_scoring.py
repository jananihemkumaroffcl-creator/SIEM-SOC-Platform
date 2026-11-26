from siem import anomaly, detection, generator as g, mitre, scoring


def test_isolation_forest_flags_attackers(events):
    f = anomaly.detect_anomalies(events)
    assert not f.empty and f.anomaly_score.between(0, 1).all()
    flagged = set(f[f.is_anomaly].src_ip)
    assert flagged & {g.BRUTE_IP, g.SCAN_IP, g.SQLI_IP, g.SPRAY_IP}


def test_too_little_data_is_safe(events):
    assert anomaly.detect_anomalies(events.head(5)).empty


def test_scoring_monotonic_and_bounded():
    assert scoring.score_alert("critical", 1) > scoring.score_alert("high", 1) > scoring.score_alert("low", 1)
    assert scoring.score_alert("high", 100) > scoring.score_alert("high", 1)
    assert scoring.score_alert("critical", 10**9) <= 100


def test_ip_score_aggregation(events):
    a = scoring.score_alerts(detection.detect_all(events, blocklist=set()))
    ips = scoring.ip_scores(a)
    top = ips.iloc[0]
    assert top.src_ip == g.BRUTE_IP and top.threat_level == "critical" and top.threat_score <= 100
    assert "T1110" in top.techniques and "T1078" in top.techniques


def test_mitre_lookup():
    assert mitre.lookup("T1110.003")["name"] == "Password Spraying"
    assert mitre.lookup("T1110.999")["tactic"] == "Credential Access"  # falls back to parent
    assert mitre.lookup(None)["tactic"] == "Unmapped"
    assert mitre.from_sigma_tags(["attack.initial_access", "attack.t1190"]) == "T1190"
