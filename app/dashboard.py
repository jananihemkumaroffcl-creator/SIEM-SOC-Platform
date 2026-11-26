"""Streamlit SOC console.  Run:  streamlit run app/dashboard.py"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd  # noqa: E402
import plotly.express as px  # noqa: E402
import streamlit as st  # noqa: E402

from siem import anomaly, config, generator, mitre, pipeline, scoring, storage  # noqa: E402

SEV_ORDER = ["low", "medium", "high", "critical"]
SEV_COLORS = {"low": "#4e9f3d", "medium": "#f0b429", "high": "#f57c00", "critical": "#d62839"}
STATUSES = ["open", "investigating", "contained", "resolved", "false_positive"]

st.set_page_config(page_title="SOC Threat Detection", page_icon="🛡️", layout="wide")
engine = storage.get_engine()

# ------------------------------------------------------------------ sidebar
with st.sidebar:
    st.title("🛡️ SOC Console")
    if st.button("Load demo data"):
        with st.spinner("Generating logs and running detection..."):
            generator.generate(config.SAMPLE_DIR)
            pipeline.run([config.SAMPLE_DIR], notify=False)
        st.rerun()
    uploads = st.file_uploader("Upload logs (auth.log, access.log, Wazuh alerts.json)", accept_multiple_files=True)
    if uploads and st.button("Analyse uploaded logs"):
        tmp = Path(tempfile.mkdtemp())
        for f in uploads:
            (tmp / Path(f.name).name).write_bytes(f.getvalue())
        with st.spinner("Analysing..."):
            pipeline.run([tmp], notify=False)
        st.rerun()
    st.divider()
    sev_f = st.multiselect("Severity", SEV_ORDER, default=SEV_ORDER)
    status_f = st.multiselect("Status", STATUSES, default=STATUSES)
    min_score = st.slider("Minimum score", 0, 100, 0)

alerts, events = storage.load_alerts(engine), storage.load_events(engine)
if alerts.empty:
    st.info("No alerts yet. Click **Load demo data** or upload logs in the sidebar.")
    st.stop()

view = alerts[alerts.severity.isin(sev_f) & alerts.status.isin(status_f) & (alerts.score >= min_score)]

st.title("SOC Threat Detection & Incident Response")
k = st.columns(5)
k[0].metric("Events analysed", f"{len(events):,}")
k[1].metric("Alerts", len(view))
k[2].metric("Critical", int((view.severity == "critical").sum()))
k[3].metric("Open incidents", int((view.status == "open").sum()))
k[4].metric("Suspicious IPs", view.src_ip.nunique())

tab_over, tab_inc, tab_ip, tab_mitre, tab_ml, tab_ev = st.tabs(
    ["Overview", "Alerts & incidents", "Threat IPs", "MITRE ATT&CK", "Anomalies (ML)", "Event explorer"])

# ----------------------------------------------------------------- overview
with tab_over:
    c1, c2 = st.columns(2)
    c1.plotly_chart(px.histogram(view, x="timestamp", color="severity", nbins=48, title="Alerts over time",
                                 color_discrete_map=SEV_COLORS, category_orders={"severity": SEV_ORDER}))
    by_rule = view.groupby(["rule_id", "severity"]).size().reset_index(name="count")
    c2.plotly_chart(px.bar(by_rule, x="count", y="rule_id", color="severity", orientation="h",
                           title="Alerts by detection rule", color_discrete_map=SEV_COLORS,
                           category_orders={"severity": SEV_ORDER}))

# ---------------------------------------------------------------- incidents
with tab_inc:
    cols = ["timestamp", "severity", "score", "title", "src_ip", "user", "host", "mitre_id", "tactic", "evidence", "status", "alert_id"]
    st.dataframe(view[cols], hide_index=True)
    if not view.empty:
        st.subheader("Investigate")
        label = dict(zip(view.alert_id, view.severity.str.upper() + " · " + view.title))
        sel = st.selectbox("Alert", list(view.alert_id), format_func=lambda i: label[i])
        row = view[view.alert_id == sel].iloc[0]
        st.markdown(f"**{row.title}**  \n{row.description}  \n"
                    f"`{row.mitre_id}` {row.mitre_name} · *{row.tactic}* · score **{row.score}**")
        st.markdown("**Recommended response**\n" + "\n".join(f"- {s}" for s in mitre.playbook(row.tactic)))
        with st.form("triage"):
            status = st.selectbox("Status", STATUSES, index=STATUSES.index(row.status) if row.status in STATUSES else 0)
            notes = st.text_area("Analyst notes", value=row.analyst_notes if isinstance(row.analyst_notes, str) else "")
            if st.form_submit_button("Save"):
                storage.update_alert(engine, sel, status, notes)
                st.rerun()

# ---------------------------------------------------------------- threat IPs
with tab_ip:
    ips = scoring.ip_scores(view)
    if ips.empty:
        st.info("No IP-attributed alerts for the current filters.")
    else:
        fig = px.bar(ips.head(15), x="threat_score", y="src_ip", orientation="h", color="threat_level",
                     color_discrete_map=SEV_COLORS, range_x=[0, 100], title="Top threat IPs")
        fig.update_yaxes(autorange="reversed")
        st.plotly_chart(fig)
        st.dataframe(ips, hide_index=True)

# --------------------------------------------------------------------- MITRE
with tab_mitre:
    m = view.assign(technique=view.mitre_id.fillna("N/A") + " " + view.mitre_name.fillna(""),
                    tactic=view.tactic.fillna("Unmapped"))
    st.plotly_chart(px.treemap(m, path=[px.Constant("ATT&CK"), "tactic", "technique"], title="Detections by tactic / technique"))
    st.dataframe(m.groupby(["tactic", "technique"]).size().reset_index(name="alerts").sort_values("alerts", ascending=False),
                 hide_index=True)

# ------------------------------------------------------------------- anomaly
@st.cache_data(show_spinner=False)
def _features(df: pd.DataFrame) -> pd.DataFrame:
    return anomaly.detect_anomalies(df)


with tab_ml:
    feats = _features(events) if not events.empty else pd.DataFrame()
    if feats.empty:
        st.info("Not enough data for Isolation Forest (needs 20+ IP/time buckets).")
    else:
        feats = feats.assign(size=feats.anomaly_score + 0.15)
        st.plotly_chart(px.scatter(feats, x="events", y="failures", color="is_anomaly", size="size", size_max=18,
                                   hover_data=["src_ip", "bucket", "distinct_paths", "error_rate"],
                                   color_discrete_map={True: "#d62839", False: "#8d99ae"},
                                   title="Per-IP, 10-minute behaviour (Isolation Forest)"))
        st.dataframe(feats.sort_values("anomaly_score", ascending=False).head(25).drop(columns="size"), hide_index=True)

# -------------------------------------------------------------------- events
with tab_ev:
    if events.empty:
        st.info("No events stored.")
    else:
        c1, c2, c3 = st.columns(3)
        src = c1.multiselect("Source", sorted(events.source.dropna().unique()))
        typ = c2.multiselect("Event type", sorted(events.event_type.dropna().unique()))
        ip = c3.text_input("Source IP contains")
        ev = events
        if src:
            ev = ev[ev.source.isin(src)]
        if typ:
            ev = ev[ev.event_type.isin(typ)]
        if ip:
            ev = ev[ev.src_ip.fillna("").str.contains(ip, regex=False)]
        st.caption(f"{len(ev):,} events (showing first 5,000)")
        st.dataframe(ev.drop(columns=["raw"]).head(5000), hide_index=True)
