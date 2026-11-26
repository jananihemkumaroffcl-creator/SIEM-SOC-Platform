"""Behavioural anomaly detection with Isolation Forest.

Events are aggregated per (source IP, time bucket) into numeric features;
buckets that are easy to isolate (unusual volume/failure/error profile) are flagged.
"""
from __future__ import annotations

import pandas as pd
from sklearn.ensemble import IsolationForest

from . import config
from .detection import alerts_frame, make_alert

FEATURES = ["events", "failures", "distinct_users", "distinct_paths", "error_rate", "bytes_total", "hour"]
OUT_COLUMNS = ["src_ip", "bucket", *FEATURES, "anomaly_score", "is_anomaly"]


def build_features(df: pd.DataFrame, bucket: str = "10min") -> pd.DataFrame:
    d = df.dropna(subset=["src_ip"]).copy()
    if d.empty:
        return pd.DataFrame(columns=["src_ip", "bucket", *FEATURES])
    d["bucket"] = d.timestamp.dt.floor(bucket)
    d["is_fail"] = (d.event_type == "auth_failure").astype(int)
    d["is_err"] = (d.http_status.fillna(0) >= 400).astype(int)
    f = (d.groupby(["src_ip", "bucket"])
          .agg(events=("timestamp", "size"), failures=("is_fail", "sum"), distinct_users=("user", "nunique"),
               distinct_paths=("path", "nunique"), errors=("is_err", "sum"), bytes_total=("bytes", "sum"))
          .reset_index())
    f["error_rate"] = f.errors / f.events
    f["hour"] = f.bucket.dt.hour
    return f.drop(columns="errors")


def detect_anomalies(df: pd.DataFrame, contamination: float | None = None, min_rows: int = 20,
                     random_state: int = 42) -> pd.DataFrame:
    """Return the feature table with `anomaly_score` (0-1, higher = stranger) and `is_anomaly`."""
    f = build_features(df)
    if len(f) < min_rows:
        return pd.DataFrame(columns=OUT_COLUMNS)
    X = f[FEATURES].fillna(0)
    model = IsolationForest(n_estimators=200, random_state=random_state,
                            contamination=contamination or config.THRESHOLDS["anomaly_contamination"]).fit(X)
    raw = -model.score_samples(X)
    f["anomaly_score"] = (raw - raw.min()) / (raw.max() - raw.min() + 1e-9)
    f["is_anomaly"] = model.predict(X) == -1
    return f[OUT_COLUMNS]


def anomalies_to_alerts(f: pd.DataFrame, min_score: float | None = None) -> pd.DataFrame:
    if f.empty:
        return alerts_frame([])
    min_score = config.THRESHOLDS["anomaly_min_score"] if min_score is None else min_score
    top = (f[f.is_anomaly & (f.anomaly_score >= min_score)]
           .sort_values("anomaly_score", ascending=False).drop_duplicates("src_ip"))
    rows = [make_alert(
        "SIEM-ANOM-001", f"Anomalous behaviour from {r.src_ip}",
        "high" if r.anomaly_score >= 0.8 else "medium", r.bucket, src_ip=r.src_ip, evidence=int(r.events),
        description=f"Isolation Forest score {r.anomaly_score:.2f}: {int(r.events)} events, "
                    f"{int(r.failures)} auth failures, {int(r.distinct_paths)} distinct paths, "
                    f"error rate {r.error_rate:.0%} in one 10-min window.")
        for r in top.itertuples()]
    return alerts_frame(rows)
