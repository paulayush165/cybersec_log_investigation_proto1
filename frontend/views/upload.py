"""Log Upload and Pipeline Ingestion View."""
import os
import streamlit as st
from sqlalchemy.orm import Session

from backend.parsers.detector import LogFormatDetector
from backend.parsers.linux_auth import LinuxAuthParser
from backend.parsers.apache_web import ApacheWebParser
from backend.parsers.firewall import FirewallLogParser
from backend.parsers.windows_sec import WindowsSecurityParser
from backend.normalization.normalizer import EventNormalizer
from backend.database.repositories import EventRepository
from backend.detection.engine import DetectionEngine
from backend.incidents.service import IncidentService


def render_upload_view(session: Session):
    st.markdown("<div class='page-title'>📥 Log Ingestion & Pipeline Execution</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Upload any raw log file — the engine automatically analyzes the source environment, selects the optimal parser, normalizes events to CEM, detects threats, and correlates incidents.</div>", unsafe_allow_html=True)

    tab1, tab2 = st.tabs(["📁 Ingest Log File", "🧪 Benchmark Attack Datasets"])

    event_repo = EventRepository(session)
    detection_engine = DetectionEngine()
    incident_service = IncidentService(session)
    normalizer = EventNormalizer()

    with tab1:
        uploaded_file = st.file_uploader(
            "Upload any cybersecurity log file",
            type=["log", "txt", "csv", "json"],
            help="Maximum file size 50MB. Log contents are validated, sanitized, and safely parsed."
        )

        if uploaded_file is not None:
            file_bytes = uploaded_file.getvalue()
            if len(file_bytes) > 50 * 1024 * 1024:
                st.error("❌ File size exceeds 50MB limit.")
                return

            text_content = file_bytes.decode("utf-8", errors="replace")
            
            # Real-time automated format detection
            det_result = LogFormatDetector.detect(text_content)

            st.markdown(
                f"""
                <div class="sec-card" style="border-left: 3px solid var(--accent); margin-top: 1rem; margin-bottom: 1.2rem;">
                    <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.5rem;">
                        <div>
                            <span style="color: var(--accent); font-size: 0.72rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em;">
                                ⚡ Auto-Analyzed Environment
                            </span>
                            <h4 style="margin: 2px 0 0 0; color: var(--text); font-size: 1.05rem;">{det_result.display_name}</h4>
                        </div>
                        <span class="badge" style="background: var(--accent-soft); color: var(--accent); border: 1px solid var(--border-accent);">
                            Confidence: {det_result.confidence:.0%}
                        </span>
                    </div>
                    <p style="margin: 8px 0 0 0; color: var(--text-secondary); font-size: 0.83rem;">
                        {det_result.reason}
                    </p>
                </div>
                """,
                unsafe_allow_html=True
            )

            st.caption(f"Source file: `{uploaded_file.name}` ({len(file_bytes):,} bytes, ~{len(text_content.splitlines()):,} lines)")

            col_btn, col_opt = st.columns([2, 1])
            with col_btn:
                execute_clicked = st.button("🚀 Ingest & Execute Pipeline (Auto-Parsed)", type="primary", use_container_width=True)
            with col_opt:
                with st.expander("⚙️ Manual Override (Optional)"):
                    override_choice = st.selectbox(
                        "Override Detected Format",
                        ["auto", "linux_auth", "apache_web", "firewall_network", "windows_security"],
                        format_func=lambda x: {
                            "auto": f"Auto-Detect: {det_result.display_name}",
                            "linux_auth": "Linux Authentication (auth.log / secure)",
                            "apache_web": "Apache / Nginx Web Access Log",
                            "firewall_network": "Network Firewall Log (UFW / iptables)",
                            "windows_security": "Windows Security Event Dataset"
                        }.get(x, x),
                        label_visibility="collapsed"
                    )

            if execute_clicked:
                with st.spinner(f"Auto-ingesting as {det_result.display_name} (Parse → Normalize → Detect → Correlate)..."):
                    # Select parser
                    if override_choice == "linux_auth":
                        parser = LinuxAuthParser()
                        chosen_label = "Linux Authentication"
                    elif override_choice == "apache_web":
                        parser = ApacheWebParser()
                        chosen_label = "Apache / Nginx Web"
                    elif override_choice == "firewall_network":
                        parser = FirewallLogParser()
                        chosen_label = "Network Firewall"
                    elif override_choice == "windows_security":
                        parser = WindowsSecurityParser()
                        chosen_label = "Windows Security"
                    else:
                        parser = det_result.parser_class()
                        chosen_label = det_result.display_name

                    # 1. Parse
                    token_dicts = parser.parse_text(text_content)
                    
                    # 2. Normalize
                    events = normalizer.normalize_batch(token_dicts)
                    
                    # 3. Persist Events
                    event_repo.save_batch(events)
                    
                    # 4. Detect
                    alerts = detection_engine.evaluate(events)
                    
                    # 5. Correlate & Build Incidents
                    incidents = incident_service.process_and_correlate(events, alerts)
                    
                    # 6. Commit
                    session.commit()

                st.success(f"✅ Auto-Ingestion Complete! Parsed via **{chosen_label}**. Persisted **{len(events)}** events, triggered **{len(alerts)}** threat alerts, and correlated **{len(incidents)}** incident(s).")
                st.info("💡 Navigate to **Threat Detections** or **Incident Center** in the navigation menu to inspect the results.")
        else:
            st.info("👆 Upload or drop any log file above to begin automatic schema analysis and pipeline execution.")

    with tab2:
        st.markdown("##### Pre-Configured Benchmark Attack Datasets")
        st.write("Load realistic multi-stage cyber attack datasets to test detection and AI correlation pipelines:")

        col1, col2 = st.columns(2)
        with col1:
            if st.button("🔥 1. Linux SSH Brute Force & PrivEsc", use_container_width=True):
                sample_path = os.path.join(os.path.dirname(__file__), "..", "..", "backend", "sample_data", "linux_auth_attack.log")
                if os.path.exists(sample_path):
                    with open(sample_path, "r", encoding="utf-8") as f:
                        text_content = f.read()
                    parser, det = LogFormatDetector.get_parser(text_content)
                    token_dicts = parser.parse_text(text_content)
                    events = normalizer.normalize_batch(token_dicts)
                    event_repo.save_batch(events)
                    alerts = detection_engine.evaluate(events)
                    incidents = incident_service.process_and_correlate(events, alerts)
                    session.commit()
                    st.success(f"✅ Loaded Linux SSH Sample (Auto-Detected: {det.display_name})! {len(events)} events, {len(alerts)} alerts, {len(incidents)} incident(s).")

            if st.button("🌐 2. Apache Web Vulnerability Scan", use_container_width=True):
                sample_path = os.path.join(os.path.dirname(__file__), "..", "..", "backend", "sample_data", "apache_access_scan.log")
                if os.path.exists(sample_path):
                    with open(sample_path, "r", encoding="utf-8") as f:
                        text_content = f.read()
                    parser, det = LogFormatDetector.get_parser(text_content)
                    token_dicts = parser.parse_text(text_content)
                    events = normalizer.normalize_batch(token_dicts)
                    event_repo.save_batch(events)
                    alerts = detection_engine.evaluate(events)
                    incidents = incident_service.process_and_correlate(events, alerts)
                    session.commit()
                    st.success(f"✅ Loaded Apache Web Sample (Auto-Detected: {det.display_name})! {len(events)} events, {len(alerts)} alerts, {len(incidents)} incident(s).")

        with col2:
            if st.button("🛡️ 3. Firewall Suspicious Outbound Flow", use_container_width=True):
                sample_path = os.path.join(os.path.dirname(__file__), "..", "..", "backend", "sample_data", "firewall_outbound.log")
                if os.path.exists(sample_path):
                    with open(sample_path, "r", encoding="utf-8") as f:
                        text_content = f.read()
                    parser, det = LogFormatDetector.get_parser(text_content)
                    token_dicts = parser.parse_text(text_content)
                    events = normalizer.normalize_batch(token_dicts)
                    event_repo.save_batch(events)
                    alerts = detection_engine.evaluate(events)
                    incidents = incident_service.process_and_correlate(events, alerts)
                    session.commit()
                    st.success(f"✅ Loaded Firewall Sample (Auto-Detected: {det.display_name})! {len(events)} events, {len(alerts)} alerts, {len(incidents)} incident(s).")

            if st.button("🪟 4. Windows Security Event Dataset", use_container_width=True):
                sample_path = os.path.join(os.path.dirname(__file__), "..", "..", "backend", "sample_data", "windows_security_sample.json")
                if os.path.exists(sample_path):
                    with open(sample_path, "r", encoding="utf-8") as f:
                        text_content = f.read()
                    parser, det = LogFormatDetector.get_parser(text_content)
                    token_dicts = parser.parse_text(text_content)
                    events = normalizer.normalize_batch(token_dicts)
                    event_repo.save_batch(events)
                    alerts = detection_engine.evaluate(events)
                    incidents = incident_service.process_and_correlate(events, alerts)
                    session.commit()
                    st.success(f"✅ Loaded Windows Security Sample (Auto-Detected: {det.display_name})! {len(events)} events, {len(alerts)} alerts, {len(incidents)} incident(s).")

        st.markdown("<div style='margin-top: 1.5rem;'></div>", unsafe_allow_html=True)
        if st.button("🗑️ Reset / Clear All Database Records", type="secondary", use_container_width=True):
            from backend.database.models import EventORM, DetectionORM, IncidentORM, incident_events_association
            session.execute(incident_events_association.delete())
            session.query(DetectionORM).delete()
            session.query(IncidentORM).delete()
            session.query(EventORM).delete()
            session.commit()
            st.warning("All database records cleared.")
