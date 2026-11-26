"""Persistence layer (SQLAlchemy): SQLite by default, PostgreSQL via SIEM_DB_URL."""
from __future__ import annotations

from pathlib import Path

import pandas as pd
from sqlalchemy import (Column, DateTime, Float, Integer, MetaData, String, Table, Text,
                        create_engine, inspect, select, text, update)

from . import config

metadata = MetaData()
alerts_table = Table(
    "alerts", metadata,
    Column("alert_id", String(32), primary_key=True),
    Column("timestamp", DateTime), Column("rule_id", String(64)), Column("title", String(255)),
    Column("severity", String(16)), Column("src_ip", String(64)), Column("user", String(128)),
    Column("host", String(128)), Column("description", Text), Column("mitre_id", String(16)),
    Column("mitre_name", String(128)), Column("tactic", String(64)), Column("evidence", Integer),
    Column("score", Float), Column("status", String(20), default="open"), Column("analyst_notes", Text),
)


def get_engine(url: str | None = None):
    url = url or config.DB_URL
    if url.startswith("sqlite:///") and ":memory:" not in url:
        Path(url.split("sqlite:///", 1)[1]).parent.mkdir(parents=True, exist_ok=True)
    return create_engine(url)


def init_db(engine) -> None:
    metadata.create_all(engine)


def save_events(engine, events: pd.DataFrame) -> None:
    events.to_sql("events", engine, if_exists="replace", index=False, chunksize=500)


def save_alerts(engine, alerts: pd.DataFrame) -> pd.DataFrame:
    """Insert only alerts not seen before (alert_id is deterministic), keeping analyst triage
    status on re-runs. Returns the newly inserted alerts."""
    init_db(engine)
    if alerts.empty:
        return alerts
    with engine.connect() as conn:
        existing = {r[0] for r in conn.execute(select(alerts_table.c.alert_id))}
    new = alerts[~alerts.alert_id.isin(existing)].drop_duplicates("alert_id").copy()
    if new.empty:
        return new
    new["status"], new["analyst_notes"] = "open", ""
    new.to_sql("alerts", engine, if_exists="append", index=False)
    return new


def update_alert(engine, alert_id: str, status: str, notes: str = "") -> None:
    with engine.begin() as conn:
        conn.execute(update(alerts_table).where(alerts_table.c.alert_id == alert_id)
                     .values(status=status, analyst_notes=notes))


def load_alerts(engine) -> pd.DataFrame:
    init_db(engine)
    with engine.connect() as conn:
        return pd.read_sql(text("SELECT * FROM alerts ORDER BY score DESC"), conn, parse_dates=["timestamp"])


def load_events(engine) -> pd.DataFrame:
    if not inspect(engine).has_table("events"):
        return pd.DataFrame()
    with engine.connect() as conn:
        return pd.read_sql(text("SELECT * FROM events"), conn, parse_dates=["timestamp"])
