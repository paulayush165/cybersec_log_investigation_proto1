"""Incidents Management and Triage View."""
import streamlit as st
from sqlalchemy.orm import Session

from backend.database.repositories import IncidentRepository
from backend.models.incidents import IncidentStatus
from frontend.components import render_severity_badge


def render_incidents_view(session: Session):
    st.markdown("<div class='page-title'>📁 Incident Center</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Review correlated multi-stage security incidents, triage statuses, and select an incident for deep-dive investigation.</div>", unsafe_allow_html=True)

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
    
    current_active = st.session_state.get("active_incident_id", list(incident_options.keys())[0])
    if current_active not in incident_options:
        current_active = list(incident_options.keys())[0]

    selected_id = st.selectbox(
        "Active Incident",
        options=list(incident_options.keys()),
        index=list(incident_options.keys()).index(current_active),
        format_func=lambda x: incident_options[x]
    )

    st.session_state["active_incident_id"] = selected_id
    active_inc = incident_repo.get_by_id(selected_id)

    if active_inc:
        st.markdown("<div style='margin-top: 1rem;'></div>", unsafe_allow_html=True)
        c1, c2, c3 = st.columns([3, 1, 1.2])
        with c1:
            st.markdown(f"### {active_inc.title}")
        with c2:
            st.markdown(f"**Severity:** {render_severity_badge(active_inc.severity)}", unsafe_allow_html=True)
        with c3:
            current_status = active_inc.status.value
            new_status = st.selectbox(
                "Lifecycle Status",
                ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"],
                index=["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].index(current_status),
                key=f"status_{active_inc.incident_id}"
            )
            if new_status != current_status:
                active_inc.status = IncidentStatus(new_status)
                incident_repo.save(active_inc)
                session.commit()
                st.success(f"Status updated to {new_status}")
                st.rerun()

        st.markdown(f"**Temporal Window:** `{active_inc.first_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}` → `{active_inc.last_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}` &nbsp;|&nbsp; **Correlation Confidence:** `{active_inc.confidence * 100:.0f}%`")
        
        st.markdown("##### Correlated Entities")
        if active_inc.involved_entities:
            ent_cols = st.columns(min(len(active_inc.involved_entities), 4))
            for idx, ent in enumerate(active_inc.involved_entities):
                with ent_cols[idx % 4]:
                    st.markdown(f"🏷️ **{ent.entity_type.upper()}:** `{ent.entity_value}` ({ent.role})")
        else:
            st.caption("No specific entities recorded.")

        st.markdown("<div style='margin-top: 1rem;'></div>", unsafe_allow_html=True)
        st.markdown("##### Triggered Detection Rules & MITRE Tactics")
        for reason in active_inc.detection_reasons:
            st.markdown(f"- ⚠️ {reason}")

        st.markdown("<div style='margin-top: 1.5rem;'></div>", unsafe_allow_html=True)
        st.markdown("##### Investigation Deep Dives")
        col_nav1, col_nav2, col_nav3 = st.columns(3)
        with col_nav1:
            if st.button("⏱️ View Chronological Timeline", use_container_width=True):
                st.session_state["nav_page"] = "⏱️ Timeline Visualizer"
                st.rerun()
        with col_nav2:
            if st.button("🔬 Inspect Forensic Evidence", use_container_width=True):
                st.session_state["nav_page"] = "🔬 Forensic Evidence"
                st.rerun()
        with col_nav3:
            if st.button("🤖 Launch AI Co-Pilot Report", use_container_width=True, type="primary"):
                st.session_state["nav_page"] = "🤖 AI Co-Pilot"
                st.rerun()
