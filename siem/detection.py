"""Rule-based detectors: brute force, spraying, account compromise, web attacks,
scanning, threat-intel (blocklist) hits and Wazuh alert ingestion."""
from __future__ import annotations

import hashlib
from pathlib import Path

import pandas as pd

from . import config, mitre

ALERT_COLUMNS = ["alert_id", "timestamp", "rule_id", "title", "severity", "src_ip", "user",
                 "host", "description", "mitre_id", "mitre_name", "tactic", "evidence"]
SEVERITIES = ["low", "medium", "high", "critical"]


def _none(v):
    try:
        return None if pd.isna(v) else v
    except (TypeError, ValueError):
        return v


def make_alert(rule_id, title, severity, timestamp, description="", src_ip=None, user=None,
               host=None, mitre_id=None, evidence=1) -> dict:
    src_ip, user, host = _none(src_ip), _none(user), _none(host)
    m = mitre.lookup(_none(mitre_id))
    ts = pd.Timestamp(timestamp)
    key = f"{rule_id}|{src_ip}|{user}|{host}|{ts.isoformat()}"
    return {"alert_id": hashlib.sha1(key.encode()).hexdigest()[:16], "timestamp": ts,
            "rule_id": rule_id, "title": title, "severity": severity, "src_ip": src_ip,
            "user": user, "host": host, "description": description, "mitre_id": m["id"],
            "mitre_name": m["name"], "tactic": m["tactic"], "evidence": int(evidence)}


def alerts_frame(rows: list[dict]) -> pd.DataFrame:
    return pd.DataFrame(rows, columns=ALERT_COLUMNS)


def _bump(sev: str) -> str:
    return SEVERITIES[min(SEVERITIES.index(sev) + 1, len(SEVERITIES) - 1)]


def _first_crossing(times: list, values: list, window: str, threshold: int):
    """Sliding window over sorted `times`; counts distinct `values` in the window.
    Returns (peak_distinct, first_time_threshold_reached | None)."""
    from collections import Counter
    win, counts, left, peak, first = pd.Timedelta(window), Counter(), 0, 0, None
    for right in range(len(times)):
        counts[values[right]] += 1
        while times[right] - times[left] > win:
            counts[values[left]] -= 1
            if counts[values[left]] == 0:
                del counts[values[left]]
            left += 1
        peak = max(peak, len(counts))
        if first is None and len(counts) >= threshold:
            first = times[right]
    return peak, first


def _burst(g: pd.DataFrame, threshold: int, window: str):
    times = list(g.sort_values("timestamp").timestamp)
    return _first_crossing(times, list(range(len(times))), window, threshold)


# ---------------------------------------------------------------- SSH ----
def detect_bruteforce(df: pd.DataFrame, cfg: dict) -> list[dict]:
    fails = df[(df.event_type == "auth_failure") & df.src_ip.notna()]
    thr, rows = cfg["bruteforce_failures"], []
    for ip, g in fails.groupby("src_ip"):
        peak, first = _burst(g, thr, cfg["bruteforce_window"])
        if first is None:
            continue
        sev = "critical" if peak >= thr * 4 else "high"
        rows.append(make_alert(
            "SIEM-BF-001", f"SSH brute-force from {ip}", sev, first, src_ip=ip, mitre_id="T1110",
            host=g.host.iloc[0], evidence=len(g),
            description=f"{peak} failed logins within {cfg['bruteforce_window']} "
                        f"({len(g)} total, {g.user.nunique()} usernames)."))
    return rows


def detect_spraying(df: pd.DataFrame, cfg: dict) -> list[dict]:
    fails = df[(df.event_type == "auth_failure") & df.src_ip.notna()]
    thr, rows = cfg["spray_users"], []
    for ip, g in fails.groupby("src_ip"):
        g = g.sort_values("timestamp")
        peak, first = _first_crossing(list(g.timestamp), list(g.user.fillna("?")), cfg["spray_window"], thr)
        if first is None:
            continue
        rows.append(make_alert(
            "SIEM-SPRAY-001", f"Password spraying from {ip}", "high", first, src_ip=ip,
            mitre_id="T1110.003", host=g.host.iloc[0], evidence=len(g),
            description=f"{peak} distinct usernames tried within {cfg['spray_window']}."))
    return rows


def detect_compromise(df: pd.DataFrame, cfg: dict) -> list[dict]:
    """Successful login shortly after a burst of failures from the same IP."""
    fails = df[(df.event_type == "auth_failure") & df.src_ip.notna()]
    succ = df[(df.event_type == "auth_success") & df.src_ip.notna()]
    look, rows = pd.Timedelta(cfg["compromise_window"]), []
    for _, r in succ.iterrows():
        w = fails[(fails.src_ip == r.src_ip) & (fails.timestamp <= r.timestamp)
                  & (fails.timestamp >= r.timestamp - look)]
        if len(w) >= cfg["bruteforce_failures"]:
            rows.append(make_alert(
                "SIEM-COMP-001", f"Successful login after brute force ({r.user} from {r.src_ip})",
                "critical", r.timestamp, src_ip=r.src_ip, user=r.user, host=r.host,
                mitre_id="T1078", evidence=len(w) + 1,
                description=f"{len(w)} failures from this IP in the {cfg['compromise_window']} "
                            f"before a successful login - likely account compromise."))
    return rows


# ---------------------------------------------------------------- Web ----
WEB_PATTERNS = {
    "SQL injection": ("SIEM-WEB-SQLI", "high",
        r"(?i)(?:union\s+(?:all\s+)?select|\bor\s+1\s*=\s*1|\bsleep\s*\(\s*\d+|information_schema|'\s*(?:--|#))"),
    "Cross-site scripting": ("SIEM-WEB-XSS", "medium",
        r"(?i)(?:<script|javascript:|onerror\s*=|onload\s*=)"),
    "Path traversal": ("SIEM-WEB-LFI", "high", r"(?:\.\./|\.\.\\)"),
    "Command injection": ("SIEM-WEB-CMDI", "high",
        r"(?i)(?:;|\|\||&&)\s*(?:cat|ls|wget|curl|nc|bash|whoami|id)\b|\$\("),
}


def detect_web_attacks(df: pd.DataFrame, cfg: dict) -> list[dict]:
    web = df[(df.event_type == "http_request") & df.src_ip.notna() & df.path.notna()]
    rows = []
    for name, (rule_id, sev, rx) in WEB_PATTERNS.items():
        hits = web[web.path.str.contains(rx, regex=True)]
        for ip, g in hits.groupby("src_ip"):
            s = _bump(sev) if len(g) >= 10 else sev
            rows.append(make_alert(
                rule_id, f"{name} attempt from {ip}", s, g.timestamp.min(), src_ip=ip,
                host=g.host.iloc[0], mitre_id="T1190", evidence=len(g),
                description=f"{len(g)} request(s); first: {g.path.iloc[0][:120]}"))
    return rows


def detect_scanning(df: pd.DataFrame, cfg: dict) -> list[dict]:
    err = df[(df.event_type == "http_request") & df.http_status.isin([403, 404]) & df.src_ip.notna()]
    rows = []
    for ip, g in err.groupby("src_ip"):
        peak, first = _burst(g, cfg["scan_errors"], cfg["scan_window"])
        if first is None:
            continue
        rows.append(make_alert(
            "SIEM-SCAN-001", f"Web scanning / forced browsing from {ip}", "medium", first,
            src_ip=ip, host=g.host.iloc[0], mitre_id="T1595", evidence=len(g),
            description=f"{peak} 403/404 responses within {cfg['scan_window']} "
                        f"({g.path.nunique()} distinct paths)."))
    return rows


# ------------------------------------------------------ Threat intel ----
def load_blocklist(path: Path | str | None = None) -> set[str]:
    p = Path(path or config.BLOCKLIST_FILE)
    if not p.exists():
        return set()
    return {ln.split("#")[0].strip() for ln in p.read_text().splitlines() if ln.split("#")[0].strip()}


def detect_threat_intel(df: pd.DataFrame, blocklist: set[str]) -> list[dict]:
    if not blocklist:
        return []
    hits, rows = df[df.src_ip.isin(blocklist)], []
    for ip, g in hits.groupby("src_ip"):
        rows.append(make_alert(
            "SIEM-TI-001", f"Activity from blocklisted IP {ip}", "high", g.timestamp.min(),
            src_ip=ip, host=g.host.iloc[0], mitre_id="T1595", evidence=len(g),
            description=f"{len(g)} event(s) from an IP on the threat-intel blocklist."))
    return rows


# ------------------------------------------------------------- Wazuh ----
def _wazuh_sev(level: int) -> str:
    return "critical" if level >= 13 else "high" if level >= 10 else "medium" if level >= 7 else "low"


def detect_wazuh(df: pd.DataFrame, cfg: dict) -> list[dict]:
    w = df[(df.event_type == "wazuh_alert") & (df.wazuh_level >= cfg["wazuh_min_level"])]
    return [make_alert(f"WAZUH-{r.wazuh_rule_id}", f"[Wazuh] {r.message}", _wazuh_sev(int(r.wazuh_level)),
                       r.timestamp, src_ip=r.src_ip, user=r.user, host=r.host, mitre_id=r.mitre_id,
                       description=f"Wazuh rule {r.wazuh_rule_id}, level {int(r.wazuh_level)}.")
            for r in w.itertuples()]


def detect_all(df: pd.DataFrame, cfg: dict | None = None, blocklist: set[str] | None = None) -> pd.DataFrame:
    cfg = {**config.THRESHOLDS, **(cfg or {})}
    if df.empty:
        return alerts_frame([])
    blocklist = load_blocklist() if blocklist is None else blocklist
    rows = (detect_bruteforce(df, cfg) + detect_spraying(df, cfg) + detect_compromise(df, cfg)
            + detect_web_attacks(df, cfg) + detect_scanning(df, cfg)
            + detect_threat_intel(df, blocklist) + detect_wazuh(df, cfg))
    return alerts_frame(rows)
