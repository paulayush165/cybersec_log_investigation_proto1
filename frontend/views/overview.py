"""System Overview KPI Dashboard View."""
import streamlit as st
import pandas as pd
import plotly.express as px
from sqlalchemy.orm import Session

from backend.database.repositories import EventRepository, DetectionRepository, IncidentRepository
from frontend.components import render_metric_card, render_incident_card


def render_overview_view(session: Session):
    st.subheader("🛡️ Security Operations Center (SOC) Overview")
    
    event_repo = EventRepository(session)
    detection_repo = DetectionRepository(session)
    incident_repo = IncidentRepository(session)
    
    total_events = event_repo.count()
    alerts = detection_repo.get_all()
    incidents = incident_repo.get_all()
    
    open_incidents = [i for i in incidents if i.status.value == "OPEN"]
    critical_count = sum(1 for i in incidents if i.severity.value in ["CRITICAL", "HIGH"])

    # Top KPI Metrics Row
    col1, col2, col3, col4 = st.columns(4)
    render_metric_card(col1, f"{total_events:,}", "Total Events Ingested")
    render_metric_card(col2, len(alerts), "Active Detections / Alerts")
    render_metric_card(col3, len(incidents), "Correlated Incidents")
    render_metric_card(col4, critical_count, "High / Critical Severity")

    st.markdown("---")

    if total_events == 0:
        st.info("ℹ️ No log data ingested yet. Go to the **Upload & Ingest** tab to upload log files or load synthetic attack datasets.")
        return

    # Charts Row
    c1, c2 = st.columns(2)
    
    with c1:
        st.markdown("##### Incident Severity Breakdown")
        if incidents:
            sev_counts = pd.Series([i.severity.value for i in incidents]).value_counts().reset_index()
            sev_counts.columns = ["Severity", "Count"]
            fig_sev = px.pie(
                sev_counts,
                names="Severity",
                values="Count",
                color="Severity",
                color_discrete_map={
                    "CRITICAL": "#f85149",
                    "HIGH": "#d29922",
                    "MEDIUM": "#58a6ff",
                    "LOW": "#3fb950",
                    "INFO": "#8b949e"
                },
                hole=0.4
            )
            fig_sev.update_layout(margin=dict(l=20, r=20, t=20, b=20), paper_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig_sev, use_container_width=True)
        else:
            st.write("No incidents generated.")

    with c2:
        st.markdown("##### Detection Rule Activity")
        if alerts:
            rule_counts = pd.Series([a.rule_name for a in alerts]).value_counts().reset_index()
            rule_counts.columns = ["Rule Name", "Alert Count"]
            fig_rules = px.bar(
                rule_counts,
                x="Alert Count",
                y="Rule Name",
                orientation="h",
                color="Alert Count",
                color_continuous_scale="Viridis"
            )
            fig_rules.update_layout(margin=dict(l=20, r=20, t=20, b=20), paper_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig_rules, use_container_width=True)
        else:
            st.write("No detection alerts.")

    st.markdown("---")
    st.markdown("##### Recent Correlated Incidents")
    if incidents:
        for inc in incidents[:3]:
            render_incident_card(inc)
    else:
        st.write("No incidents to display.")
