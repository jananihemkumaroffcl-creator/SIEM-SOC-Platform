"""Regex log parsers -> one normalised event DataFrame.

Supported inputs (auto-detected per line):
  * Linux auth/syslog  (sshd, sudo, useradd)
  * Apache/Nginx combined access log
  * Wazuh alerts.json  (one JSON object per line)

All timestamps are normalised to naive UTC.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote_plus

import pandas as pd

COLUMNS = [
    "timestamp", "source", "host", "event_type", "user", "src_ip", "status",
    "method", "path", "http_status", "bytes", "user_agent", "command",
    "message", "wazuh_rule_id", "wazuh_level", "mitre_id", "raw",
]

IP = r"\d{1,3}(?:\.\d{1,3}){3}"
RE_SYSLOG = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w\-./]+?)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
RE_FAILED = re.compile(rf"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>{IP}) port \d+")
RE_ACCEPTED = re.compile(rf"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>{IP}) port \d+")
RE_INVALID = re.compile(rf"Invalid user (?P<user>\S+) from (?P<ip>{IP})")
RE_SUDO = re.compile(r"^\s*(?P<user>\S+)\s*:\s*(?:.*?;\s*)?TTY=\S+\s*;\s*PWD=\S+\s*;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$")
RE_USERADD = re.compile(r"new user: name=(?P<user>[^,\s]+)")
RE_WEB = re.compile(
    rf'^(?P<ip>{IP})\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+'
    rf'(?P<status>\d{{3}})\s+(?P<bytes>\d+|-)\s+"[^"]*"\s+"(?P<ua>[^"]*)"'
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _row(**kw) -> dict:
    row = dict.fromkeys(COLUMNS)
    row.update(kw)
    return row


def _syslog_ts(text: str, year: int | None) -> datetime:
    now = _utcnow()
    y = year or now.year
    ts = datetime.strptime(f"{y} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
    if year is None and ts > now + timedelta(days=1):  # log from last December
        ts = ts.replace(year=y - 1)
    return ts


def parse_syslog_line(line: str, year: int | None = None) -> dict | None:
    m = RE_SYSLOG.match(line.strip())
    if not m:
        return None
    msg, proc = m["msg"], m["proc"]
    base = dict(timestamp=_syslog_ts(m["ts"], year), source="syslog", host=m["host"],
                message=msg, raw=line.strip())
    if proc == "sshd":
        for rx, etype, status in ((RE_FAILED, "auth_failure", "failure"),
                                  (RE_ACCEPTED, "auth_success", "success"),
                                  (RE_INVALID, "invalid_user", "failure")):
            mm = rx.search(msg)
            if mm:
                return _row(**dict(base, event_type=etype, user=mm["user"], src_ip=mm["ip"], status=status))
    elif proc == "sudo":
        mm = RE_SUDO.match(msg)
        if mm:
            return _row(**dict(base, event_type="privilege_escalation", user=mm["user"],
                               command=mm["cmd"].strip(), status="success"))
    elif proc.startswith("useradd"):
        mm = RE_USERADD.search(msg)
        if mm:
            return _row(**dict(base, event_type="user_created", user=mm["user"], status="success"))
    return _row(**dict(base, event_type="system"))


def parse_web_line(line: str, host: str = "web") -> dict | None:
    m = RE_WEB.match(line.strip())
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).replace(tzinfo=None)
    code = int(m["status"])
    return _row(timestamp=ts, source="web", host=host, event_type="http_request", src_ip=m["ip"],
                status="failure" if code >= 400 else "success", method=m["method"],
                path=unquote_plus(m["path"]), http_status=code,
                bytes=0 if m["bytes"] == "-" else int(m["bytes"]), user_agent=m["ua"], raw=line.strip())


def parse_wazuh_line(line: str) -> dict | None:
    try:
        d = json.loads(line)
        rule, data = d.get("rule", {}), d.get("data", {})
        mitre_ids = (rule.get("mitre") or {}).get("id") or []
        ts = pd.to_datetime(d["timestamp"], utc=True).tz_convert(None)
        return _row(timestamp=ts, source="wazuh", host=(d.get("agent") or {}).get("name"),
                    event_type="wazuh_alert", user=data.get("dstuser") or data.get("srcuser"),
                    src_ip=data.get("srcip"), message=rule.get("description"),
                    wazuh_rule_id=str(rule.get("id")), wazuh_level=int(rule.get("level", 0)),
                    mitre_id=mitre_ids[0] if mitre_ids else None, raw=line.strip())
    except (ValueError, KeyError, TypeError):
        return None


def parse_line(line: str, year: int | None = None) -> dict | None:
    s = line.strip()
    if not s:
        return None
    if s.startswith("{"):
        return parse_wazuh_line(s)
    return parse_web_line(s) or parse_syslog_line(s, year)


def _expand(paths) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.is_file() and f.suffix in {".log", ".json", ".jsonl", ".txt"})
        elif p.is_file():
            files.append(p)
    return files


def ingest(paths, year: int | None = None) -> pd.DataFrame:
    """Parse files/directories into a normalised, time-sorted DataFrame."""
    rows = []
    for f in _expand(paths):
        with open(f, errors="replace") as fh:
            for line in fh:
                r = parse_line(line, year)
                if r:
                    rows.append(r)
    df = pd.DataFrame(rows, columns=COLUMNS)
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    for c in ("bytes", "http_status", "wazuh_level"):
        df[c] = pd.to_numeric(df[c], errors="coerce")
    return df.sort_values("timestamp").reset_index(drop=True)
