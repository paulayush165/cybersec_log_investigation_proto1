"""Interactive Plotly Chronological Incident Timeline View."""
import streamlit as st
import pandas as pd
import plotly.express as px
from sqlalchemy.orm import Session

from backend.database.repositories import IncidentRepository


def render_timeline_view(session: Session):
    st.markdown("<div class='page-title'>⏱️ Incident Timeline Visualizer</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Interactive chronological reconstruction of constituent events across the incident lifecycle.</div>", unsafe_allow_html=True)

    incident_repo = IncidentRepository(session)
    incidents = incident_repo.get_all()

    if not incidents:
        st.info("No incidents found. Ingest logs to generate incident timelines.")
        return

    active_id = st.session_state.get("active_incident_id", incidents[0].incident_id)
    incident_options = {inc.incident_id: inc.title for inc in incidents}
    
    if active_id not in incident_options:
        active_id = list(incident_options.keys())[0]

    selected_id = st.selectbox(
        "Select Incident to Reconstruct",
        options=list(incident_options.keys()),
        index=list(incident_options.keys()).index(active_id),
        format_func=lambda x: incident_options[x]
    )

    st.session_state["active_incident_id"] = selected_id
    events = incident_repo.get_incident_events(selected_id)
    if not events:
        st.warning("No constituent events found for this incident.")
        return

    st.write(f"Incident incorporates **{len(events)}** chronological security events:")

    # Build timeline dataframe
    timeline_data = []
    for idx, e in enumerate(events, start=1):
        timeline_data.append({
            "Order": idx,
            "Timestamp": e.timestamp,
            "Action": e.action.value,
            "Event Type": e.event_type.value,
            "Actor / User": e.username or e.source_ip or "System",
            "Severity": e.severity.value,
            "Message": e.message
        })

    df = pd.DataFrame(timeline_data)

    # Plotly Scatter Timeline
    fig = px.scatter(
        df,
        x="Timestamp",
        y="Event Type",
        color="Severity",
        size=[12] * len(df),
        hover_data=["Order", "Action", "Actor / User", "Message"],
        color_discrete_map={
            "CRITICAL": "#f43f5e",
            "HIGH": "#f59e0b",
            "MEDIUM": "#3b82f6",
            "LOW": "#10b981",
            "INFO": "#94a3b8"
        },
        title="Incident Progression Sequence"
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#94a3b8", family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"),
        xaxis=dict(showgrid=True, gridcolor="#1e293b", tickfont=dict(color="#94a3b8")),
        yaxis=dict(showgrid=True, gridcolor="#1e293b", tickfont=dict(color="#f8fafc")),
        legend=dict(font=dict(color="#f8fafc"))
    )
    st.plotly_chart(fig, use_container_width=True)

    # Step-by-Step Chronological Sequence List
    st.markdown("##### Chronological Milestones")
    for idx, e in enumerate(events, start=1):
        sev_color = {
            "CRITICAL": "#f43f5e",
            "HIGH": "#f59e0b",
            "MEDIUM": "#3b82f6",
            "LOW": "#10b981"
        }.get(e.severity.value, "#94a3b8")

        with st.container():
            st.markdown(
                f"""
                <div style="border-left: 3px solid {sev_color}; padding: 10px 14px; margin-bottom: 8px; background: #131d31; border-radius: 0 6px 6px 0; border: 1px solid #1e293b; border-left: 3px solid {sev_color};">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span style="font-weight: 600; color: #f8fafc; font-size: 0.92rem;">Step {idx}: [{e.action.value}] {e.event_type.value}</span>
                        <span style="color: #94a3b8; font-size: 0.8rem;">{e.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}</span>
                    </div>
                    <div style="color: #cbd5e1; font-size: 0.86rem; margin-top: 4px;">{e.message}</div>
                    <div style="color: #64748b; font-size: 0.74rem; margin-top: 4px;">
                        Event ID: <code>{e.event_id}</code> &nbsp;|&nbsp; Actor: <code>{e.username or e.source_ip or 'System'}</code>
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )
