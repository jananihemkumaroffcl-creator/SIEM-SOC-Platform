import json

from siem import alerts, generator as g, pipeline, storage


def test_end_to_end(log_dir, tmp_path):
    db = f"sqlite:///{tmp_path.as_posix()}/t.db"
    res = pipeline.run([log_dir], db_url=db, notify=False, year=2026)
    assert len(res["alerts"]) > 15
    assert res["ip_scores"].iloc[0].src_ip == g.BRUTE_IP
    assert {"critical", "high", "medium", "low"} >= set(res["alerts"].severity)

    engine = storage.get_engine(db)
    stored = storage.load_alerts(engine)
    assert len(stored) == len(res["alerts"]) and (stored.status == "open").all()

    # analyst triage survives a re-run; no duplicate alerts
    aid = stored.alert_id.iloc[0]
    storage.update_alert(engine, aid, "investigating", "looking into it")
    res2 = pipeline.run([log_dir], db_url=db, notify=False, year=2026)
    assert res2["new_alerts"].empty
    again = storage.load_alerts(engine)
    assert len(again) == len(stored)
    row = again[again.alert_id == aid].iloc[0]
    assert row.status == "investigating" and row.analyst_notes == "looking into it"
    assert not storage.load_events(engine).empty


def test_notify_filters_by_severity(log_dir, tmp_path):
    res = pipeline.run([log_dir], db_url=f"sqlite:///{tmp_path.as_posix()}/n.db", notify=False, year=2026)
    out = tmp_path / "alerts.jsonl"
    n = alerts.notify(res["alerts"], "critical", log_path=out, webhook="")
    lines = [json.loads(x) for x in out.read_text().splitlines()]
    assert n == len(lines) > 0 and all(x["severity"] == "critical" for x in lines)


def test_empty_input(tmp_path):
    res = pipeline.run([tmp_path], db_url=f"sqlite:///{tmp_path.as_posix()}/e.db", notify=False)
    assert res["events"].empty and res["alerts"].empty
