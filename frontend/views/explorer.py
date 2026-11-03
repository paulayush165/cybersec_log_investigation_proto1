"""Normalized Common Event Model (CEM) Explorer View."""
import streamlit as st
import pandas as pd
from sqlalchemy.orm import Session

from backend.database.repositories import EventRepository


def render_explorer_view(session: Session):
    st.markdown("<div class='page-title'>🔍 Event Explorer (CEM)</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Browse, filter, and inspect normalized security events mapped to the unified Common Event Model.</div>", unsafe_allow_html=True)

    event_repo = EventRepository(session)
    events = event_repo.get_all(limit=1000)

    if not events:
        st.info("No events found in database. Ingest logs from **Log Ingestion** first.")
        return

    # Filter Bar
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        source_types = ["ALL"] + sorted(list({e.source_type.value for e in events}))
        selected_source = st.selectbox("Source Type", source_types)
    with c2:
        severities = ["ALL"] + ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        selected_sev = st.selectbox("Severity", severities)
    with c3:
        user_search = st.text_input("Filter by Username", placeholder="e.g. root, admin")
    with c4:
        ip_search = st.text_input("Filter by IP Address", placeholder="e.g. 192.168.1.")

    # Apply Filters
    filtered = events
    if selected_source != "ALL":
        filtered = [e for e in filtered if e.source_type.value == selected_source]
    if selected_sev != "ALL":
        filtered = [e for e in filtered if e.severity.value == selected_sev]
    if user_search:
        filtered = [e for e in filtered if e.username and user_search.lower() in e.username.lower()]
    if ip_search:
        filtered = [e for e in filtered if (e.source_ip and ip_search in e.source_ip) or (e.destination_ip and ip_search in e.destination_ip)]

    st.write(f"Displaying **{len(filtered)}** of **{len(events)}** normalized events:")

    # Build DataFrame
    df_data = [
        {
            "Event ID": str(e.event_id)[:8] + "...",
            "Timestamp (UTC)": e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "Source": e.source_type.value,
            "Type": e.event_type.value,
            "Severity": e.severity.value,
            "Action": e.action.value,
            "User": e.username or "-",
            "Source IP": e.source_ip or "-",
            "Message": e.message
        }
        for e in filtered
    ]

    df = pd.DataFrame(df_data)
    st.dataframe(df, use_container_width=True, hide_index=True)
