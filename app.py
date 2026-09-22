"""Main Streamlit Application Entry Point for AI Cybersecurity Log Investigation Platform."""
import os
import streamlit as st

from backend.database.connection import init_db, get_db_session
from frontend.views.overview import render_overview_view
from frontend.views.upload import render_upload_view
from frontend.views.explorer import render_explorer_view
from frontend.views.detections import render_detections_view
from frontend.views.incidents import render_incidents_view
from frontend.views.timeline import render_timeline_view
from frontend.views.evidence import render_evidence_view

# Streamlit Page Config
st.set_page_config(
    page_title="AI Cybersecurity Log Investigation Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Initialize database tables
init_db()

# Load custom CSS
css_path = os.path.join(os.path.dirname(__file__), "frontend", "styles.css")
if os.path.exists(css_path):
    with open(css_path, "r", encoding="utf-8") as f:
        st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)

# Sidebar Navigation
st.sidebar.markdown("## 🛡️ CyberSec Co-Pilot")
st.sidebar.caption("MCA Minor Project — Prototype 1")
st.sidebar.markdown("---")

navigation_options = [
    "🛡️ System Overview",
    "📥 Upload & Ingest",
    "🔍 Event Explorer",
    "🚨 Threat Detections",
    "📁 Incidents Center",
    "⏱️ Incident Timeline",
    "🔬 Forensic Evidence",
    "🤖 AI Investigation Co-Pilot",
    "📊 Academic Evaluation"
]

selected_view = st.sidebar.radio("Navigation", navigation_options)

st.sidebar.markdown("---")
st.sidebar.markdown(
    """
    **Project Team:**  
    • Ayush Paul (CSM25006)  
    • Rishutosh Singh (CSM25057)  
    
    *MCA Minor Project (Prototype 1)*
    """
)

# Render View within DB Session context
with get_db_session() as session:
    if selected_view == "🛡️ System Overview":
        render_overview_view(session)
    elif selected_view == "📥 Upload & Ingest":
        render_upload_view(session)
    elif selected_view == "🔍 Event Explorer":
        render_explorer_view(session)
    elif selected_view == "🚨 Threat Detections":
        render_detections_view(session)
    elif selected_view == "📁 Incidents Center":
        render_incidents_view(session)
    elif selected_view == "⏱️ Incident Timeline":
        render_timeline_view(session)
    elif selected_view == "🔬 Forensic Evidence":
        render_evidence_view(session)
    elif selected_view == "🤖 AI Investigation Co-Pilot":
        try:
            from frontend.views.ai_copilot import render_ai_copilot_view
            render_ai_copilot_view(session)
        except ImportError:
            st.info("🤖 AI Co-Pilot module loading...")
    elif selected_view == "📊 Academic Evaluation":
        try:
            from frontend.views.evaluation import render_evaluation_view
            render_evaluation_view(session)
        except ImportError:
            st.info("📊 Evaluation module loading...")
