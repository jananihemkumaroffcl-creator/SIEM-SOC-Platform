from siem import parsers


def test_ssh_failed_invalid_user():
    r = parsers.parse_line("Nov 22 02:14:05 bastion-01 sshd[5101]: Failed password for invalid user test from 203.0.113.45 port 41000 ssh2", 2026)
    assert (r["event_type"], r["user"], r["src_ip"]) == ("auth_failure", "test", "203.0.113.45")
    assert r["timestamp"].month == 11 and r["timestamp"].day == 22


def test_ssh_accepted_and_single_digit_day():
    r = parsers.parse_line("Nov  2 09:01:00 h sshd[1]: Accepted publickey for alice from 10.0.1.5 port 5555 ssh2", 2026)
    assert r["event_type"] == "auth_success" and r["timestamp"].day == 2


def test_sudo_and_useradd():
    s = parsers.parse_line("Nov 22 02:22:00 h sudo[9]: admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash", 2026)
    assert s["event_type"] == "privilege_escalation" and s["command"] == "/bin/bash"
    u = parsers.parse_line("Nov 22 02:24:00 h useradd[9]: new user: name=svc_backup, UID=1005, GID=1005", 2026)
    assert u["event_type"] == "user_created" and u["user"] == "svc_backup"


def test_web_line_decodes_path_and_converts_tz():
    line = '192.0.2.150 - - [22/Nov/2026:15:10:00 +0530] "GET /products?id=1%27%20UNION%20SELECT%20a HTTP/1.1" 500 123 "-" "sqlmap/1.7"'
    r = parsers.parse_line(line)
    assert r["path"] == "/products?id=1' UNION SELECT a"
    assert r["http_status"] == 500 and r["status"] == "failure"
    assert (r["timestamp"].hour, r["timestamp"].minute) == (9, 40)


def test_wazuh_line():
    line = '{"timestamp":"2026-11-22T02:16:00.000+0000","rule":{"id":"5763","level":10,"description":"brute force","mitre":{"id":["T1110"]}},"agent":{"name":"b"},"data":{"srcip":"1.2.3.4"}}'
    r = parsers.parse_line(line)
    assert r["wazuh_level"] == 10 and r["mitre_id"] == "T1110" and r["src_ip"] == "1.2.3.4"


def test_garbage_is_ignored():
    assert parsers.parse_line("") is None
    assert parsers.parse_wazuh_line("{not json") is None


def test_ingest_generated_logs(events):
    assert {"syslog", "web", "wazuh"} <= set(events.source)
    assert events.timestamp.is_monotonic_increasing
