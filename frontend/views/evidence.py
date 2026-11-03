"""Forensic Evidence Explorer and Raw Log Inspector View."""
import streamlit as st
import pandas as pd
from sqlalchemy.orm import Session

from backend.database.repositories import IncidentRepository


def render_evidence_view(session: Session):
    st.markdown("<div class='page-title'>🔬 Forensic Evidence Explorer</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Inspect constituent forensic evidence records and sanitized raw log strings linked to the selected incident.</div>", unsafe_allow_html=True)

    incident_repo = IncidentRepository(session)
    incidents = incident_repo.get_all()

    if not incidents:
        st.info("No incidents available. Ingest logs to generate incident evidence.")
        return

    active_id = st.session_state.get("active_incident_id", incidents[0].incident_id)
    incident_options = {inc.incident_id: inc.title for inc in incidents}
    
    if active_id not in incident_options:
        active_id = list(incident_options.keys())[0]

    selected_id = st.selectbox(
        "Select Incident to Inspect",
        options=list(incident_options.keys()),
        index=list(incident_options.keys()).index(active_id),
        format_func=lambda x: incident_options[x]
    )

    st.session_state["active_incident_id"] = selected_id
    events = incident_repo.get_incident_events(selected_id)
    if not events:
        st.warning("No constituent events found for this incident.")
        return

    st.write(f"Constituent Forensic Evidence Records: **{len(events)}**")

    for idx, e in enumerate(events, start=1):
        with st.expander(f"Evidence #{idx}: [{e.severity.value}] {e.action.value} — {e.timestamp.strftime('%H:%M:%S UTC')} ({str(e.event_id)[:8]}...)", expanded=(idx <= 2)):
            col1, col2 = st.columns(2)
            with col1:
                st.markdown(f"**Event ID (UUID):** `{e.event_id}`")
                st.markdown(f"**Timestamp (UTC):** `{e.timestamp.strftime('%Y-%m-%d %H:%M:%S')}`")
                st.markdown(f"**Source Type:** `{e.source_type.value}`")
                st.markdown(f"**Event Type:** `{e.event_type.value}`")
                st.markdown(f"**Action:** `{e.action.value}`")
            with col2:
                st.markdown(f"**Username:** `{e.username or 'N/A'}`")
                st.markdown(f"**Source IP:** `{e.source_ip or 'N/A'}`")
                st.markdown(f"**Source Port:** `{e.source_port or 'N/A'}`")
                st.markdown(f"**Destination IP / Port:** `{e.destination_ip or 'N/A'}:{e.destination_port or 'N/A'}`")
                st.markdown(f"**Protocol:** `{e.protocol or 'N/A'}`")

            st.markdown("##### Raw Log String (Untrusted Input Inspection)")
            st.code(e.raw_log, language="text")

            if e.parser_metadata:
                st.markdown("##### Parser Metadata")
                st.json(e.parser_metadata)
