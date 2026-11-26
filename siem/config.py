"""Central configuration. Override via environment variables."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
SAMPLE_DIR = DATA_DIR / "sample"
SIGMA_DIR = ROOT / "rules" / "sigma"
BLOCKLIST_FILE = DATA_DIR / "threat_intel" / "blocklist.txt"
ALERT_LOG = DATA_DIR / "alerts.jsonl"

# SQLite by default; use e.g. postgresql+psycopg2://user:pass@host:5432/siem for PostgreSQL
DB_URL = os.getenv("SIEM_DB_URL", f"sqlite:///{(DATA_DIR / 'siem.db').as_posix()}")
WEBHOOK_URL = os.getenv("SIEM_WEBHOOK_URL")  # Slack/Teams/generic JSON webhook

THRESHOLDS = {
    "bruteforce_failures": 5,        # failed logins from one IP ...
    "bruteforce_window": "5min",     # ... inside this window
    "spray_users": 5,                # distinct usernames from one IP ...
    "spray_window": "10min",         # ... inside this window
    "compromise_window": "15min",    # success after failures lookback
    "scan_errors": 15,               # 403/404 responses from one IP ...
    "scan_window": "5min",           # ... inside this window
    "wazuh_min_level": 7,            # ignore Wazuh alerts below this level
    "anomaly_contamination": 0.03,
    "anomaly_min_score": 0.6,
    "notify_min_severity": "high",
}
