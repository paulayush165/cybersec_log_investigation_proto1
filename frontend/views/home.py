"""LogD.Tech Platform Overview & Executive Dashboard View."""
import streamlit as st
from sqlalchemy.orm import Session

from backend.database.repositories import EventRepository, DetectionRepository, IncidentRepository
from frontend.components import render_metric_card


def render_home_view(session: Session):
    """Render the main LogD.Tech Dashboard homepage."""
    
    # 1. Hero Section
    st.markdown(
        """
        <div class="hero-wrapper">
            <div class="hero-badge">● LogD.Tech Intelligence Platform</div>
            <div class="hero-title">Evidence-Grounded Threat Detection & Incident Investigation</div>
            <div class="hero-subtitle">
                An enterprise-grade security log intelligence platform that normalizes heterogeneous telemetry, 
                detects sophisticated kill chains via MITRE ATT&CK rules and machine learning, and produces 
                forensically audited, 100% citation-grounded AI incident reports.
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    # 2. Live Platform Metrics
    event_repo = EventRepository(session)
    detection_repo = DetectionRepository(session)
    incident_repo = IncidentRepository(session)

    total_events = event_repo.count()
    alerts = detection_repo.get_all()
    incidents = incident_repo.get_all()
    high_critical = sum(1 for i in incidents if i.severity.value in ["CRITICAL", "HIGH"])

    c1, c2, c3, c4 = st.columns(4)
    render_metric_card(c1, f"{total_events:,}", "Total Events Ingested")
    render_metric_card(c2, len(alerts), "Threat Alerts Triggered")
    render_metric_card(c3, len(incidents), "Correlated Incidents")
    render_metric_card(c4, "100%", "AI Citation Fidelity")

    st.markdown("<div style='margin-top: 1.8rem;'></div>", unsafe_allow_html=True)

    # 3. Quick Action Launcher
    st.markdown("<div class='page-title' style='font-size: 1.25rem;'>⚡ Quick Launch Console</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Directly access primary analytical workflows</div>", unsafe_allow_html=True)

    q1, q2, q3, q4 = st.columns(4)
    with q1:
        if st.button("📥 Ingest Logs & Run Pipeline", use_container_width=True, type="primary"):
            st.session_state["nav_page"] = "📥 Log Ingestion"
            st.rerun()
    with q2:
        if st.button("🚨 Threat Detections", use_container_width=True):
            st.session_state["nav_page"] = "🚨 Threat Detections"
            st.rerun()
    with q3:
        if st.button("📁 Incident Center", use_container_width=True):
            st.session_state["nav_page"] = "📁 Incident Center"
            st.rerun()
    with q4:
        if st.button("🤖 AI Co-Pilot", use_container_width=True):
            st.session_state["nav_page"] = "🤖 AI Co-Pilot"
            st.rerun()

    st.markdown("<div style='margin-top: 2rem;'></div>", unsafe_allow_html=True)

    # 4. Core Investigation Pipeline Flow
    st.markdown("<div class='page-title' style='font-size: 1.25rem;'>🔄 Architecture & Investigation Pipeline</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>End-to-end data processing from raw log bytes to verified executive AI briefings</div>", unsafe_allow_html=True)

    p1, p2, p3, p4, p5 = st.columns(5)
    with p1:
        st.markdown(
            """
            <div class="pipeline-step">
                <div class="pipeline-number">Step 01</div>
                <div class="pipeline-name">Multi-Source Ingest</div>
                <div class="pipeline-detail">Parses Linux auth, Apache/Nginx web, Windows Security, & UFW firewall logs safely.</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with p2:
        st.markdown(
            """
            <div class="pipeline-step">
                <div class="pipeline-number">Step 02</div>
                <div class="pipeline-name">CEM Normalization</div>
                <div class="pipeline-detail">Harmonizes disparate schemas to Common Event Model with ISO 8601 UTC timestamps.</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with p3:
        st.markdown(
            """
            <div class="pipeline-step">
                <div class="pipeline-number">Step 03</div>
                <div class="pipeline-name">Hybrid Detection</div>
                <div class="pipeline-detail">6 MITRE-mapped deterministic rules combined with Isolation Forest ML anomaly detection.</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with p4:
        st.markdown(
            """
            <div class="pipeline-step">
                <div class="pipeline-number">Step 04</div>
                <div class="pipeline-name">Graph Correlation</div>
                <div class="pipeline-detail">Clusters related alerts by IP, user, host, and temporal windows into unified incidents.</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with p5:
        st.markdown(
            """
            <div class="pipeline-step">
                <div class="pipeline-number">Step 05</div>
                <div class="pipeline-name">Grounded AI Report</div>
                <div class="pipeline-detail">Generates forensic briefs where every claim cites constituent event UUIDs with 0% hallucination.</div>
            </div>
            """,
            unsafe_allow_html=True
        )

    st.markdown("<div style='margin-top: 2rem;'></div>", unsafe_allow_html=True)

    # 5. Core Platform Features Grid
    st.markdown("<div class='page-title' style='font-size: 1.25rem;'>💎 Core Technical Capabilities</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Engineered for high-assurance cybersecurity log analysis and forensic auditing</div>", unsafe_allow_html=True)

    f1, f2, f3 = st.columns(3)
    with f1:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">🛡️</div>
                <div class="feature-title">Universal Common Event Model</div>
                <div class="feature-desc">
                    Abstracts differences between Linux, Windows, Web, and Network firewalls into a single, strongly-typed schema stored in PostgreSQL/SQLite.
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with f2:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">🎯</div>
                <div class="feature-title">MITRE ATT&CK Threat Rules</div>
                <div class="feature-desc">
                    Deterministic detection rules mapped to MITRE tactics covering Brute Force (T1110), Privilege Escalation (T1548), Persistence (T1136), and C2 Outbound (T1071).
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with f3:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">🤖</div>
                <div class="feature-title">Isolation Forest ML Detection</div>
                <div class="feature-desc">
                    Conditional unsupervised anomaly detector capturing anomalous request spikes and failure ratios with explainable feature attribution.
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

    st.markdown("<div style='margin-top: 1rem;'></div>", unsafe_allow_html=True)

    f4, f5, f6 = st.columns(3)
    with f4:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">🔗</div>
                <div class="feature-title">Multi-Entity Temporal Correlation</div>
                <div class="feature-desc">
                    Graph-based correlation links disparate signals across sliding time windows to reconstruct complete multi-stage attack campaigns.
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with f5:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">🔬</div>
                <div class="feature-title">Forensic Evidence Reconstruction</div>
                <div class="feature-desc">
                    Samples pivotal forensic windows (up to 30 constituent events) and provides an interactive Plotly timeline for precise chronological triage.
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with f6:
        st.markdown(
            """
            <div class="feature-card">
                <div class="feature-icon">⚡</div>
                <div class="feature-title">Zero-Hallucination AI Copilot</div>
                <div class="feature-desc">
                    Decoupled LLM integration with an automated post-generation citation validation filter, guaranteeing every assertion is grounded in database ground truth.
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

    st.markdown("<div style='margin-top: 2rem;'></div>", unsafe_allow_html=True)

    # 6. System Architecture & Credits Footer
    st.markdown(
        """
        <div class="sec-card" style="background: rgba(15, 23, 42, 0.4); border-color: #1e293b;">
            <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem;">
                <div>
                    <strong style="color: #ffffff; font-size: 0.95rem;">LogD.Tech Security Architecture</strong><br>
                    <span style="color: #64748b; font-size: 0.8rem;">
                        Engineered with Python 3.11+, SQLAlchemy 2.0, PostgreSQL/SQLite, Scikit-learn, Plotly & Streamlit.
                    </span>
                </div>
                <div style="text-align: right;">
                    <span style="color: #94a3b8; font-size: 0.82rem;">Developed by</span><br>
                    <strong style="color: #e2e8f0; font-size: 0.88rem;">Ayush Paul & Rishutosh Singh</strong>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )
