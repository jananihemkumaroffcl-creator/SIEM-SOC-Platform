from siem import detection, generator as g


def alerts_for(events, rule_id):
    a = detection.detect_all(events, blocklist={g.BLOCKLISTED_IP})
    return a[a.rule_id == rule_id]


def test_bruteforce_flagged_critical(events):
    a = alerts_for(events, "SIEM-BF-001")
    assert g.BRUTE_IP in set(a.src_ip)
    assert a[a.src_ip == g.BRUTE_IP].severity.iloc[0] == "critical"
    assert a[a.src_ip == g.BRUTE_IP].mitre_id.iloc[0] == "T1110"


def test_no_false_positive_on_typos(events):
    a = alerts_for(events, "SIEM-BF-001")
    assert all(ip.startswith(("203.", "198.51.")) for ip in a.src_ip)


def test_password_spraying(events):
    assert g.SPRAY_IP in set(alerts_for(events, "SIEM-SPRAY-001").src_ip)


def test_compromise_after_bruteforce(events):
    a = alerts_for(events, "SIEM-COMP-001")
    assert len(a) == 1 and a.iloc[0].src_ip == g.BRUTE_IP and a.iloc[0].user == "admin"


def test_web_attack_types(events):
    for rid in ("SIEM-WEB-SQLI", "SIEM-WEB-XSS", "SIEM-WEB-LFI", "SIEM-WEB-CMDI"):
        assert g.SQLI_IP in set(alerts_for(events, rid).src_ip), rid


def test_scanner_and_blocklist(events):
    assert g.SCAN_IP in set(alerts_for(events, "SIEM-SCAN-001").src_ip)
    assert g.BLOCKLISTED_IP in set(alerts_for(events, "SIEM-TI-001").src_ip)


def test_wazuh_threshold(events):
    a = detection.detect_all(events, blocklist=set())
    w = a[a.rule_id.str.startswith("WAZUH-")]
    assert set(w.rule_id) == {"WAZUH-5763", "WAZUH-550"}  # level-5 alert ignored
    assert w[w.rule_id == "WAZUH-5763"].severity.iloc[0] == "high"


def test_alert_ids_are_deterministic(events):
    a1 = detection.detect_all(events, blocklist=set()).alert_id
    a2 = detection.detect_all(events, blocklist=set()).alert_id
    assert list(a1) == list(a2) and a1.is_unique
