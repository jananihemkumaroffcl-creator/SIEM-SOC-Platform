"""Automated alerting: console log + JSONL file + optional webhook (Slack/Teams/generic)."""
from __future__ import annotations

import json
import logging
import urllib.request
from pathlib import Path

import pandas as pd

from . import config

log = logging.getLogger("siem.alerts")
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _post(url: str, payload: dict) -> None:
    req = urllib.request.Request(url, data=json.dumps(payload, default=str).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=5).close()
    except Exception as exc:  # never let alert delivery crash the pipeline
        log.error("webhook delivery failed: %s", exc)


def notify(alerts: pd.DataFrame, min_severity: str = "high", log_path: Path | str | None = None,
           webhook: str | None = None) -> int:
    """Send alerts at/above `min_severity`. Returns number dispatched."""
    if alerts.empty:
        return 0
    sel = alerts[alerts.severity.map(SEV_ORDER) >= SEV_ORDER[min_severity]]
    path = Path(log_path or config.ALERT_LOG)
    path.parent.mkdir(parents=True, exist_ok=True)
    webhook = webhook if webhook is not None else config.WEBHOOK_URL
    with open(path, "a") as fh:
        for rec in sel.to_dict("records"):
            log.warning("[%s] %s | ip=%s | %s | score=%s", rec["severity"].upper(), rec["title"],
                        rec["src_ip"], rec["mitre_id"], rec.get("score"))
            fh.write(json.dumps(rec, default=str) + "\n")
            if webhook:
                _post(webhook, {"text": f":rotating_light: *{rec['severity'].upper()}* {rec['title']}\n"
                                        f"{rec['description']}\nMITRE: {rec['mitre_id']} ({rec['tactic']})"})
    return len(sel)
