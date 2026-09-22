"""Reusable UI components for Streamlit Dashboard."""
import html
import streamlit as st
from backend.models.events import SeverityLevel


def render_severity_badge(severity: SeverityLevel) -> str:
    """Return HTML string for styled severity badge."""
    sev_str = severity.value if isinstance(severity, SeverityLevel) else str(severity).upper()
    sev_class = f"badge-{sev_str.lower()}"
    return f'<span class="badge {sev_class}">{html.escape(sev_str)}</span>'


def render_metric_card(col, value: str, label: str):
    """Render a styled KPI metric card in a Streamlit column."""
    with col:
        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-value">{html.escape(str(value))}</div>
                <div class="metric-label">{html.escape(str(label))}</div>
            </div>
            """,
            unsafe_allow_html=True
        )


def render_incident_card(incident):
    """Render an incident summary card."""
    sev_badge = render_severity_badge(incident.severity)
    status_str = incident.status.value if hasattr(incident.status, "value") else str(incident.status)
    time_str = incident.first_seen.strftime("%Y-%m-%d %H:%M:%S UTC")
    
    st.markdown(
        f"""
        <div class="sec-card">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                <h4 style="margin: 0; color: #f0f6fc;">{html.escape(incident.title)}</h4>
                <div>{sev_badge} <span style="font-size: 0.8rem; color: #8b949e; margin-left: 8px;">[{html.escape(status_str)}]</span></div>
            </div>
            <p style="margin: 4px 0; color: #8b949e; font-size: 0.85rem;">
                <strong>First Seen:</strong> {time_str} | <strong>Confidence:</strong> {incident.confidence * 100:.0f}%
            </p>
            <p style="margin: 6px 0; color: #c9d1d9; font-size: 0.9rem;">
                <strong>Detection Reasons:</strong> {html.escape(', '.join(incident.detection_reasons[:2]))}
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )
