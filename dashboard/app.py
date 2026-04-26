import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from pathlib import Path
import json
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from threat_lens.db import EventStore
from threat_lens.detect.mitre import TACTICS, get_tactic_name


st.set_page_config(page_title="ThreatLens", page_icon="🔍", layout="wide")

DB_PATH = "data/events.db"


@st.cache_resource
def get_db():
    return EventStore(DB_PATH)


def main():
    st.title("ThreatLens — Threat Detection Dashboard")

    if not Path(DB_PATH).exists():
        st.warning("No data found. Run the pipeline first: `python run_pipeline.py`")
        return

    db = get_db()

    tab_overview, tab_alerts, tab_vulns, tab_mitre, tab_hunting = st.tabs([
        "Overview", "Alerts", "Vulnerabilities", "MITRE Coverage", "Threat Hunting"
    ])

    with tab_overview:
        render_overview(db)

    with tab_alerts:
        render_alerts(db)

    with tab_vulns:
        render_vulnerabilities(db)

    with tab_mitre:
        render_mitre_coverage(db)

    with tab_hunting:
        render_threat_hunting(db)


def render_overview(db):
    col1, col2, col3, col4 = st.columns(4)

    event_count = db.count_events()
    alerts = db.get_alerts()
    vulns = db.get_vulnerabilities()

    col1.metric("Total Events", event_count)
    col2.metric("Total Alerts", len(alerts))
    col3.metric("Open Vulnerabilities", sum(1 for v in vulns if v["status"] == "open"))
    col4.metric("Critical Alerts", sum(1 for a in alerts if a["severity"] == "critical"))

    st.subheader("Alerts by Severity")
    sev_counts = db.count_alerts_by_severity()
    if sev_counts:
        sev_order = ["critical", "high", "medium", "low", "info"]
        colors = {"critical": "#dc3545", "high": "#fd7e14", "medium": "#ffc107",
                  "low": "#28a745", "info": "#6c757d"}
        df = pd.DataFrame([
            {"severity": s, "count": sev_counts.get(s, 0)}
            for s in sev_order if s in sev_counts
        ])
        fig = px.bar(df, x="severity", y="count", color="severity",
                     color_discrete_map=colors, title="Alert Distribution")
        fig.update_layout(showlegend=False)
        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Alerts by MITRE ATT&CK Tactic")
    tactic_counts = db.count_alerts_by_tactic()
    if tactic_counts:
        df_tactic = pd.DataFrame([
            {"tactic": get_tactic_name(k), "count": v}
            for k, v in tactic_counts.items()
        ]).sort_values("count", ascending=True)
        fig = px.bar(df_tactic, x="count", y="tactic", orientation="h",
                     title="MITRE ATT&CK Tactic Coverage")
        st.plotly_chart(fig, use_container_width=True)


def render_alerts(db):
    st.subheader("Alert List")
    sev_filter = st.selectbox("Filter by severity", ["all", "critical", "high", "medium", "low", "info"])
    status_filter = st.selectbox("Filter by status", ["all", "new", "triaged", "investigating", "resolved"])

    alerts = db.get_alerts(
        severity=sev_filter if sev_filter != "all" else None,
        status=status_filter if status_filter != "all" else None,
    )

    if not alerts:
        st.info("No alerts match the current filters.")
        return

    df = pd.DataFrame(alerts)
    display_cols = ["alert_id", "rule_name", "severity", "mitre_tactic",
                    "mitre_technique", "source_ip", "dest_ip", "timestamp", "status"]
    available = [c for c in display_cols if c in df.columns]
    st.dataframe(df[available], use_container_width=True)


def render_vulnerabilities(db):
    st.subheader("Vulnerability Tracker")

    vulns = db.get_vulnerabilities()
    if not vulns:
        st.info("No vulnerabilities tracked yet.")
        return

    df = pd.DataFrame(vulns)

    status_counts = df["status"].value_counts()
    fig = px.pie(values=status_counts.values, names=status_counts.index,
                 title="Vulnerability Status")
    st.plotly_chart(fig, use_container_width=True)

    st.dataframe(df, use_container_width=True)


def render_mitre_coverage(db):
    st.subheader("MITRE ATT&CK Heat Map")

    tactic_counts = db.count_alerts_by_tactic()
    if not tactic_counts:
        st.info("No alerts to map.")
        return

    all_tactics = list(TACTICS.keys())
    tactic_names = [TACTICS[t]["name"] for t in all_tactics]
    counts = [tactic_counts.get(t, 0) for t in all_tactics]

    fig = go.Figure(data=go.Bar(
        x=tactic_names,
        y=counts,
        marker_color=[
            "#dc3545" if c > 3 else "#fd7e14" if c > 1 else "#28a745" if c > 0 else "#e9ecef"
            for c in counts
        ],
    ))
    fig.update_layout(
        title="Detection Coverage Across MITRE ATT&CK Tactics",
        xaxis_title="Tactic",
        yaxis_title="Alert Count",
        xaxis_tickangle=-45,
    )
    st.plotly_chart(fig, use_container_width=True)

    st.subheader("Tactic Details")
    for tactic_key in all_tactics:
        name = TACTICS[tactic_key]["name"]
        count = tactic_counts.get(tactic_key, 0)
        techniques = TACTICS[tactic_key]["techniques"]
        with st.expander(f"{name} — {count} alert(s)"):
            st.write("**Techniques monitored:**")
            for tid, tname in techniques.items():
                st.write(f"- {tid}: {tname}")


def render_threat_hunting(db):
    st.subheader("SPL Threat Hunting Queries")
    st.write("These queries are designed for Splunk. In local mode, the equivalent "
             "analysis runs against the SQLite database.")

    spl_dir = Path("threat_lens/splunk/spl")
    if spl_dir.exists():
        for spl_file in sorted(spl_dir.glob("*.spl")):
            with st.expander(spl_file.stem.replace("_", " ").title()):
                st.code(spl_file.read_text(), language="sql")

    st.subheader("Quick Analysis")

    alerts = db.get_alerts()
    if not alerts:
        st.info("Run the pipeline first to generate data.")
        return

    df = pd.DataFrame(alerts)

    st.write("**Top Source IPs by Alert Count**")
    if "source_ip" in df.columns:
        top_src = df["source_ip"].value_counts().head(10)
        st.bar_chart(top_src)

    st.write("**Alert Timeline**")
    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        timeline = df.set_index("timestamp").resample("5min").size()
        st.line_chart(timeline)


if __name__ == "__main__":
    main()
