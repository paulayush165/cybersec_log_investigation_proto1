"""Incidents Management and Triage View."""
import streamlit as st
from sqlalchemy.orm import Session

from backend.database.repositories import IncidentRepository
from backend.models.incidents import IncidentStatus
from frontend.components import render_severity_badge


def render_incidents_view(session: Session):
    st.subheader("📁 Correlated Incidents Management")
    st.write("Review consolidated multi-stage security incidents and select an incident for forensic investigation.")

    incident_repo = IncidentRepository(session)
    incidents = incident_repo.get_all()

    if not incidents:
        st.info("No correlated incidents found. Ingest logs with security threats to generate incidents.")
        return

    # Incident Selection Box
    incident_options = {
        inc.incident_id: f"[{inc.severity.value}] {inc.title} ({inc.first_seen.strftime('%H:%M:%S')} - {inc.last_seen.strftime('%H:%M:%S')})"
        for inc in incidents
    }
    
    selected_id = st.selectbox(
        "Select Active Incident to Investigate",
        options=list(incident_options.keys()),
        format_func=lambda x: incident_options[x]
    )

    st.session_state["active_incident_id"] = selected_id
    active_inc = incident_repo.get_by_id(selected_id)

    if active_inc:
        st.markdown("---")
        c1, c2, c3 = st.columns([3, 1, 1])
        with c1:
            st.markdown(f"### {active_inc.title}")
        with c2:
            st.markdown(f"**Severity:** {render_severity_badge(active_inc.severity)}", unsafe_allow_html=True)
        with c3:
            current_status = active_inc.status.value
            new_status = st.selectbox(
                "Status",
                ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"],
                index=["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].index(current_status),
                key=f"status_{active_inc.incident_id}"
            )
            if new_status != current_status:
                active_inc.status = IncidentStatus(new_status)
                incident_repo.save(active_inc)
                st.success(f"Updated status to {new_status}")
                st.rerun()

        st.markdown(f"**Time Span:** `{active_inc.first_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}` to `{active_inc.last_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}` | **Confidence Score:** `{active_inc.confidence * 100:.0f}%`")
        
        st.markdown("##### Involved Entities")
        ent_cols = st.columns(len(active_inc.involved_entities) if active_inc.involved_entities else 1)
        for idx, ent in enumerate(active_inc.involved_entities):
            with ent_cols[idx]:
                st.markdown(f"🏷️ **{ent.entity_type.upper()}:** `{ent.entity_value}` ({ent.role})")

        st.markdown("##### Triggered Detection Rules & MITRE Tactics")
        for reason in active_inc.detection_reasons:
            st.markdown(f"- ⚠️ {reason}")

        st.info("👉 Use the **Incident Timeline**, **Forensic Evidence**, and **AI Investigation** tabs to inspect this incident in depth.")
