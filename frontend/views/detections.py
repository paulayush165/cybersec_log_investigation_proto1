"""Threat Detections and Alerts View."""
import streamlit as st
import pandas as pd
from sqlalchemy.orm import Session

from backend.database.repositories import DetectionRepository
from frontend.components import render_severity_badge


def render_detections_view(session: Session):
    st.markdown("<div class='page-title'>🚨 Threat Detections & Alerts</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Inspect explainable deterministic security rule matches, unsupervised anomaly detections, and MITRE ATT&CK tactics.</div>", unsafe_allow_html=True)

    detection_repo = DetectionRepository(session)
    alerts = detection_repo.get_all()

    if not alerts:
        st.info("No threat alerts detected yet. Ingest security logs to run automated detection.")
        return

    st.write(f"Total Detections Triggered: **{len(alerts)}**")

    for alert in alerts:
        sev_badge = render_severity_badge(alert.severity)
        tactic_str = f"**MITRE ATT&CK:** `{alert.mitre_tactic}` ({alert.mitre_technique})" if alert.mitre_tactic else ""
        
        with st.expander(f"[{alert.severity.value}] {alert.rule_id}: {alert.rule_name} — {alert.detected_at.strftime('%H:%M:%S UTC')}", expanded=True):
            st.markdown(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                    <div>{sev_badge} <strong style="font-size: 1.05rem; margin-left: 8px; color: #f8fafc;">{alert.rule_name}</strong></div>
                    <span style="color: #94a3b8; font-size: 0.82rem;">{alert.detected_at.strftime('%Y-%m-%d %H:%M:%S UTC')}</span>
                </div>
                """,
                unsafe_allow_html=True
            )
            st.markdown(f"**Description:** {alert.description}")
            if alert.mitre_tactic:
                st.markdown(tactic_str)
            st.info(f"💡 **Explainability / Root Cause:** {alert.explanation}")
            st.caption(f"Constituent Trigger Events ({len(alert.trigger_event_ids)}): {', '.join([str(eid)[:8] + '...' for eid in alert.trigger_event_ids])}")
