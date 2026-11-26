"""End-to-end pipeline: ingest -> detect (rules + Sigma + ML) -> score -> store -> notify.

    python -m siem.pipeline --generate                 # demo data
    python -m siem.pipeline --logs /var/log/auth.log /var/ossec/logs/alerts/alerts.json
"""
from __future__ import annotations

import argparse
import logging

import pandas as pd

from . import alerts as alerting
from . import anomaly, config, detection, generator, parsers, scoring, sigma, storage

log = logging.getLogger("siem.pipeline")


def run(paths, db_url: str | None = None, cfg: dict | None = None, notify: bool = True,
        year: int | None = None) -> dict:
    cfg = {**config.THRESHOLDS, **(cfg or {})}
    events = parsers.ingest(paths, year=year)
    if events.empty:
        log.warning("no parsable events found in %s", paths)
        return {"events": events, "alerts": detection.alerts_frame([]), "ip_scores": pd.DataFrame(), "new_alerts": pd.DataFrame()}

    feats = anomaly.detect_anomalies(events, contamination=cfg["anomaly_contamination"])
    parts = [detection.detect_all(events, cfg),
             sigma.run_sigma(events, sigma.load_rules(config.SIGMA_DIR)),
             anomaly.anomalies_to_alerts(feats, cfg["anomaly_min_score"])]
    alerts = scoring.score_alerts(pd.concat([p for p in parts if not p.empty], ignore_index=True)) \
        if any(not p.empty for p in parts) else detection.alerts_frame([]).assign(score=[])

    engine = storage.get_engine(db_url)
    storage.save_events(engine, events)
    new = storage.save_alerts(engine, alerts)
    if notify and not new.empty:
        alerting.notify(new, cfg["notify_min_severity"])
    return {"events": events, "alerts": alerts,
            "ip_scores": scoring.ip_scores(alerts) if not alerts.empty else pd.DataFrame(),
            "new_alerts": new}


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Run the SIEM detection pipeline")
    ap.add_argument("--logs", nargs="+", default=[str(config.SAMPLE_DIR)], help="log files or directories")
    ap.add_argument("--generate", action="store_true", help="write demo logs into the first --logs directory first")
    ap.add_argument("--db", help="SQLAlchemy URL (default: SIEM_DB_URL or SQLite)")
    ap.add_argument("--year", type=int, help="year for syslog timestamps (default: current)")
    ap.add_argument("--no-notify", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if args.generate:
        generator.generate(args.logs[0])
    res = run(args.logs, db_url=args.db, notify=not args.no_notify, year=args.year)
    a = res["alerts"]
    print(f"events={len(res['events'])} alerts={len(a)} new={len(res['new_alerts'])}")
    if not a.empty:
        print(a.severity.value_counts().to_string())
        print("\nTop threat IPs:")
        print(res["ip_scores"].head(5)[["src_ip", "threat_score", "threat_level", "alerts", "techniques"]].to_string(index=False))


if __name__ == "__main__":
    main()
