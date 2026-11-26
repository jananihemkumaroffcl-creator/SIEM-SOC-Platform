# 🛡️ SOC Threat Detection & Incident Response Platform (SIEM)

A compact, end-to-end SIEM in Python. It ingests Linux auth logs, web access logs and **Wazuh** alerts,
detects threats with hand-written rules, **Sigma** rules and an **Isolation Forest** model, maps every
finding to **MITRE ATT&CK**, scores it, stores it in SQLite/PostgreSQL, fires automated alerts and gives
analysts a **Streamlit** console for triage.

```
 auth.log ─┐                    ┌─ rule detectors (brute force, spraying, compromise, web attacks, scanning, blocklist)
 access.log├─► parsers (regex) ─┼─ Sigma engine (rules/sigma/*.yml)         ─► MITRE map ─► threat score ─► SQL DB ─► Streamlit
 Wazuh JSON┘   normalised events └─ Isolation Forest (per-IP behaviour)                                  └► alerts (log / JSONL / webhook)
```

## Features
| Capability | How |
|---|---|
| Brute-force detection | sliding window of failed SSH logins per IP (`SIEM-BF-001`) |
| Password spraying | many distinct usernames per IP (`SIEM-SPRAY-001`, T1110.003) |
| Account compromise | successful login right after a failure burst (`SIEM-COMP-001`, T1078) |
| Suspicious IP monitoring | threat-intel blocklist, web scanning (403/404 bursts), scanner user-agents |
| Web attacks | SQLi, XSS, path traversal, command injection (T1190) |
| Anomaly detection | Isolation Forest over per-IP / 10-min features |
| Sigma rules | own mini engine: modifiers, lists, `and/or/not`, `1 of sel*` |
| Wazuh | ingests `alerts.json`; level ≥ 7 becomes an alert, keeps Wazuh's MITRE ids |
| Threat scoring | per-alert (severity + evidence) and per-IP noisy-OR score, 0-100 |
| Incident response | status workflow, analyst notes, recommended actions per tactic |
| Automated alerts | console + `data/alerts.jsonl` + Slack/Teams webhook (`SIEM_WEBHOOK_URL`) |

## Quick start
```bash
python -m venv .venv && source .venv/scripts/activate
pip install -r requirements.txt

python -m siem.pipeline --generate      # synthetic logs + full detection run (SQLite)
streamlit run app/dashboard.py          # open http://localhost:8501
pytest -q
```

Analyse your own logs:
```bash
python -m siem.pipeline --logs /var/log/auth.log /var/log/nginx/access.log /var/ossec/logs/alerts/alerts.json
```

### Docker (app + PostgreSQL)
```bash
docker compose up --build        # http://localhost:8501
```
Set `SIEM_GENERATE=0` and mount real logs (see `docker-compose.yml`) to analyse live data.

## Wazuh integration
Point the pipeline at the manager's JSON alerts file (`/var/ossec/logs/alerts/alerts.json`).
Each line is parsed into the common schema; alerts at or above `wazuh_min_level` (default 7) are
promoted to SIEM alerts, so Wazuh detections and the platform's own detections share one scored view.

## Writing Sigma rules
Drop a `.yml` in `rules/sigma/`. Fields are the normalised event columns
(`path`, `user_agent`, `event_type`, `user`, `command`, `http_status`, `src_ip`, `host`, ...).
```yaml
title: Interactive Root Shell via sudo
id: siem-sigma-0004
detection:
  selection:
    event_type: privilege_escalation
    command|contains: ['/bin/bash', '/bin/sh']
  condition: selection
level: high
tags: [attack.privilege_escalation, attack.t1548]   # technique id drives MITRE mapping
```

## Configuration
| Env var | Default | Purpose |
|---|---|---|
| `SIEM_DB_URL` | `sqlite:///data/siem.db` | any SQLAlchemy URL, e.g. `postgresql+psycopg2://user:pw@host/siem` |
| `SIEM_WEBHOOK_URL` | – | Slack/Teams/generic webhook for alerts ≥ `notify_min_severity` |

Detection thresholds live in `siem/config.py` (`THRESHOLDS`). Add IPs to `data/threat_intel/blocklist.txt`.

## Project layout
```
siem/        parsers · detection · sigma · anomaly · mitre · scoring · alerts · storage · pipeline · generator
app/         dashboard.py  (Streamlit + Plotly)
rules/sigma/ Sigma rules
tests/       pytest suite (parsers, detectors, Sigma engine, ML, scoring, end-to-end)
```

## Notes & limitations
- Syslog lines carry no year/timezone: pass `--year` if needed; timestamps are treated as UTC.
- Isolation Forest is unsupervised: it ranks unusual behaviour, so expect some benign flags on small datasets.
- Demo attacker IPs come from RFC 5737 documentation ranges.

## Roadmap
GeoIP enrichment · real threat-intel feeds · tail/stream ingestion · Windows event logs · SOAR actions (auto-block).
