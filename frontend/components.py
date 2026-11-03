"""Reusable UI components for LogD.Tech Platform."""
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
            <div class="card-head">
                <h4 class="card-title">{html.escape(incident.title)}</h4>
                <div class="card-head-right">
                    {sev_badge}
                    <span class="pill">{html.escape(status_str)}</span>
                </div>
            </div>
            <div class="card-meta">
                <span><strong>First seen</strong>{time_str}</span>
                <span><strong>Confidence</strong>{incident.confidence * 100:.0f}%</span>
            </div>
            <p class="card-body">
                <strong>Triggers</strong>{html.escape(', '.join(incident.detection_reasons[:2]))}
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )
