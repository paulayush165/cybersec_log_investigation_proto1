"""Log Upload and Ingestion View."""
import os
import streamlit as st
from sqlalchemy.orm import Session

from backend.parsers.linux_auth import LinuxAuthParser
from backend.normalization.normalizer import EventNormalizer
from backend.database.repositories import EventRepository
from backend.detection.engine import DetectionEngine
from backend.incidents.service import IncidentService


def render_upload_view(session: Session):
    st.subheader("📥 Log Ingestion & Pipeline Execution")
    st.write("Upload cybersecurity log files to parse, normalize, detect threats, and correlate incidents.")

    tab1, tab2 = st.tabs(["📁 Upload Log File", "🧪 Load Sample Attack Datasets"])

    event_repo = EventRepository(session)
    detection_engine = DetectionEngine()
    incident_service = IncidentService(session)
    normalizer = EventNormalizer()

    with tab1:
        log_type = st.selectbox(
            "Select Log Format",
            ["linux_auth", "apache_web", "firewall_network", "windows_security"],
            format_func=lambda x: {
                "linux_auth": "Linux Authentication (auth.log / secure)",
                "apache_web": "Apache/Nginx Web Access Log",
                "firewall_network": "Network Firewall Log (UFW/iptables)",
                "windows_security": "Windows Security Event Dataset"
            }.get(x, x)
        )

        uploaded_file = st.file_uploader(
            "Choose a log file",
            type=["log", "txt", "csv", "json"],
            help="Max size 50MB. Contents are treated as untrusted and safely parsed."
        )

        if uploaded_file is not None:
            file_bytes = uploaded_file.getvalue()
            if len(file_bytes) > 50 * 1024 * 1024:
                st.error("❌ File size exceeds 50MB limit.")
                return

            st.caption(f"Selected file: `{uploaded_file.name}` ({len(file_bytes):,} bytes)")

            if st.button("🚀 Ingest & Run Investigation Pipeline", type="primary", use_container_width=True):
                with st.spinner("Executing Ingestion Pipeline (Parse → Normalize → Detect → Correlate)..."):
                    text_content = file_bytes.decode("utf-8", errors="replace")
                    
                    # 1. Parse based on log type
                    if log_type == "linux_auth":
                        from backend.parsers.linux_auth import LinuxAuthParser
                        parser = LinuxAuthParser()
                    elif log_type == "apache_web":
                        from backend.parsers.apache_web import ApacheWebParser
                        parser = ApacheWebParser()
                    elif log_type == "firewall_network":
                        from backend.parsers.firewall import FirewallLogParser
                        parser = FirewallLogParser()
                    elif log_type == "windows_security":
                        from backend.parsers.windows_sec import WindowsSecurityParser
                        parser = WindowsSecurityParser()
                    else:
                        from backend.parsers.linux_auth import LinuxAuthParser
                        parser = LinuxAuthParser()

                    token_dicts = parser.parse_text(text_content)
                    
                    # 2. Normalize
                    events = normalizer.normalize_batch(token_dicts)
                    
                    # 3. Persist Events
                    event_repo.save_batch(events)
                    
                    # 4. Detect
                    alerts = detection_engine.evaluate(events)
                    
                    # 5. Correlate & Build Incidents
                    incidents = incident_service.process_and_correlate(events, alerts)
                    
                    # 6. Explicit DB Commit
                    session.commit()

                st.success(f"✅ Ingestion Complete! Persisted **{len(events)}** events, triggered **{len(alerts)}** threat alerts, and correlated **{len(incidents)}** incident(s).")
                st.info("💡 Navigate to **🔍 Event Explorer**, **🚨 Threat Detections**, or **📁 Incidents Center** on the sidebar to inspect the results.")

    with tab2:
        st.markdown("##### Pre-Packaged Benchmark Attack Datasets")
        st.write("Load realistic sample cybersecurity attack datasets to test and evaluate the platform:")

        col1, col2 = st.columns(2)
        with col1:
            if st.button("🔥 1. Linux SSH Brute Force & PrivEsc Log", use_container_width=True):
                sample_path = os.path.join(os.path.dirname(__file__), "..", "..", "backend", "sample_data", "linux_auth_attack.log")
                if os.path.exists(sample_path):
                    with open(sample_path, "r", encoding="utf-8") as f:
                        text_content = f.read()
                    from backend.parsers.linux_auth import LinuxAuthParser
                    token_dicts = LinuxAuthParser().parse_text(text_content)
                    events = normalizer.normalize_batch(token_dicts)
                    event_repo.save_batch(events)
                    alerts = detection_engine.evaluate(events)
                    incidents = incident_service.process_and_correlate(events, alerts)
                    session.commit()
                    st.success(f"✅ Loaded Linux SSH Sample! {len(events)} events, {len(alerts)} alerts, {len(incidents)} incident(s).")
                    st.info("💡 Open **📁 Incidents Center** to investigate.")

            if st.button("🌐 2. Apache Web Vulnerability Scan Log", use_container_width=True):
                sample_path = os.path.join(os.path.dirname(__file__), "..", "..", "backend", "sample_data", "apache_access_scan.log")
                if os.path.exists(sample_path):
                    with open(sample_path, "r", encoding="utf-8") as f:
                        text_content = f.read()
                    from backend.parsers.apache_web import ApacheWebParser
                    token_dicts = ApacheWebParser().parse_text(text_content)
                    events = normalizer.normalize_batch(token_dicts)
                    event_repo.save_batch(events)
                    alerts = detection_engine.evaluate(events)
                    incidents = incident_service.process_and_correlate(events, alerts)
                    session.commit()
                    st.success(f"✅ Loaded Apache Web Sample! {len(events)} events, {len(alerts)} alerts, {len(incidents)} incident(s).")
                    st.info("💡 Open **🔍 Event Explorer** to view web requests.")

        with col2:
            if st.button("🛡️ 3. Firewall Suspicious Outbound Flow Log", use_container_width=True):
                sample_path = os.path.join(os.path.dirname(__file__), "..", "..", "backend", "sample_data", "firewall_outbound.log")
                if os.path.exists(sample_path):
                    with open(sample_path, "r", encoding="utf-8") as f:
                        text_content = f.read()
                    from backend.parsers.firewall import FirewallLogParser
                    token_dicts = FirewallLogParser().parse_text(text_content)
                    events = normalizer.normalize_batch(token_dicts)
                    event_repo.save_batch(events)
                    alerts = detection_engine.evaluate(events)
                    incidents = incident_service.process_and_correlate(events, alerts)
                    session.commit()
                    st.success(f"✅ Loaded Firewall Sample! {len(events)} events, {len(alerts)} alerts, {len(incidents)} incident(s).")
                    st.info("💡 Open **🚨 Threat Detections** to view alerts.")

            if st.button("🪟 4. Windows Security Event Dataset (JSON)", use_container_width=True):
                sample_path = os.path.join(os.path.dirname(__file__), "..", "..", "backend", "sample_data", "windows_security_sample.json")
                if os.path.exists(sample_path):
                    with open(sample_path, "r", encoding="utf-8") as f:
                        text_content = f.read()
                    from backend.parsers.windows_sec import WindowsSecurityParser
                    token_dicts = WindowsSecurityParser().parse_text(text_content)
                    events = normalizer.normalize_batch(token_dicts)
                    event_repo.save_batch(events)
                    alerts = detection_engine.evaluate(events)
                    incidents = incident_service.process_and_correlate(events, alerts)
                    session.commit()
                    st.success(f"✅ Loaded Windows Security Sample! {len(events)} events, {len(alerts)} alerts, {len(incidents)} incident(s).")
                    st.info("💡 Open **📁 Incidents Center** to investigate.")

        st.markdown("---")
        if st.button("🗑️ Reset / Clear All Database Records", type="secondary", use_container_width=True):
            from backend.database.models import EventORM, DetectionORM, IncidentORM, incident_events_association
            session.execute(incident_events_association.delete())
            session.query(DetectionORM).delete()
            session.query(IncidentORM).delete()
            session.query(EventORM).delete()
            session.commit()
            st.warning("All database records cleared.")
