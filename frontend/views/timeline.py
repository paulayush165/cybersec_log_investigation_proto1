"""Interactive Plotly Chronological Incident Timeline View."""
import streamlit as st
import pandas as pd
import plotly.express as px
from sqlalchemy.orm import Session

from backend.database.repositories import IncidentRepository


def render_timeline_view(session: Session):
    st.subheader("⏱️ Chronological Incident Timeline Visualizer")
    st.write("Interactive forensic timeline showing constituent events in chronological sequence.")

    incident_repo = IncidentRepository(session)
    incidents = incident_repo.get_all()

    if not incidents:
        st.info("No incidents found. Ingest logs to generate incident timelines.")
        return

    active_id = st.session_state.get("active_incident_id", incidents[0].incident_id)
    incident_options = {inc.incident_id: inc.title for inc in incidents}
    
    selected_id = st.selectbox(
        "Select Incident",
        options=list(incident_options.keys()),
        index=list(incident_options.keys()).index(active_id) if active_id in incident_options else 0,
        format_func=lambda x: incident_options[x]
    )

    events = incident_repo.get_incident_events(selected_id)
    if not events:
        st.warning("No constituent events found for this incident.")
        return

    st.write(f"Incident includes **{len(events)}** chronological events:")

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
            "CRITICAL": "#f85149",
            "HIGH": "#d29922",
            "MEDIUM": "#58a6ff",
            "LOW": "#3fb950",
            "INFO": "#8b949e"
        },
        title="Event Progression Sequence"
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(showgrid=True, gridcolor="#30363d"),
        yaxis=dict(showgrid=True, gridcolor="#30363d")
    )
    st.plotly_chart(fig, use_container_width=True)

    # Step-by-Step Chronological Sequence List
    st.markdown("##### Detailed Event Milestones")
    for idx, e in enumerate(events, start=1):
        sev_color = {
            "CRITICAL": "#f85149",
            "HIGH": "#d29922",
            "MEDIUM": "#58a6ff",
            "LOW": "#3fb950"
        }.get(e.severity.value, "#8b949e")

        with st.container():
            st.markdown(
                f"""
                <div style="border-left: 3px solid {sev_color}; padding: 8px 14px; margin-bottom: 8px; background: #161b22; border-radius: 0 6px 6px 0;">
                    <div style="display: flex; justify-content: space-between;">
                        <span style="font-weight: 600; color: #f0f6fc;">Step {idx}: [{e.action.value}] {e.event_type.value}</span>
                        <span style="color: #8b949e; font-size: 0.85rem;">{e.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}</span>
                    </div>
                    <div style="color: #c9d1d9; font-size: 0.88rem; margin-top: 4px;">{e.message}</div>
                    <div style="color: #8b949e; font-size: 0.75rem; margin-top: 2px;">
                        Event ID: <code>{e.event_id}</code> | Source IP: <code>{e.source_ip or 'N/A'}</code> | User: <code>{e.username or 'N/A'}</code>
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )
