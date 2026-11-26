"""Threat scoring: per-alert and per-IP (0-100)."""
from __future__ import annotations

import math

import pandas as pd

SEV_WEIGHT = {"low": 10, "medium": 30, "high": 55, "critical": 80}
IP_COLUMNS = ["src_ip", "threat_score", "threat_level", "alerts", "techniques", "first_seen", "last_seen"]


def level(score: float) -> str:
    return "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"


def score_alert(severity: str, evidence: int) -> float:
    """Severity base + up to 15 points for volume of evidence (log2 scaled)."""
    boost = min(15.0, 4 * math.log2(max(int(evidence or 1), 1)))
    return round(min(100.0, SEV_WEIGHT.get(severity, 10) + boost), 1)


def score_alerts(alerts: pd.DataFrame) -> pd.DataFrame:
    alerts = alerts.copy()
    alerts["score"] = [score_alert(s, e) for s, e in zip(alerts.severity, alerts.evidence)]
    return alerts.sort_values(["score", "timestamp"], ascending=[False, True]).reset_index(drop=True)


def ip_scores(alerts: pd.DataFrame) -> pd.DataFrame:
    """Combine alert scores per IP as a noisy-OR so many alerts raise the score but never exceed 100."""
    rows = []
    for ip, g in alerts.dropna(subset=["src_ip"]).groupby("src_ip"):
        combined = round(100 * (1 - math.prod(1 - s / 100 for s in g.score)), 1)
        rows.append({"src_ip": ip, "threat_score": combined, "threat_level": level(combined),
                     "alerts": len(g), "techniques": ", ".join(sorted(set(g.mitre_id.dropna()))),
                     "first_seen": g.timestamp.min(), "last_seen": g.timestamp.max()})
    df = pd.DataFrame(rows, columns=IP_COLUMNS)
    return df.sort_values("threat_score", ascending=False).reset_index(drop=True)
