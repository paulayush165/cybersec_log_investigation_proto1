"""Main Streamlit Application Entry Point for LogD.Tech."""
import os
import streamlit as st

from backend.database.connection import init_db, get_db_session
from frontend.views.home import render_home_view
from frontend.views.overview import render_overview_view
from frontend.views.upload import render_upload_view
from frontend.views.explorer import render_explorer_view
from frontend.views.detections import render_detections_view
from frontend.views.incidents import render_incidents_view
from frontend.views.timeline import render_timeline_view
from frontend.views.evidence import render_evidence_view
from frontend.views.ai_copilot import render_ai_copilot_view
from frontend.views.evaluation import render_evaluation_view
from frontend.theme import current_mode, light_css

# Streamlit Page Config
st.set_page_config(
    page_title="LogD.Tech | Security Log Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Initialize database schema
init_db()

# Appearance: dark is the baseline palette in styles.css; light layers token overrides on top.
# The mode is mirrored into the URL so it survives a reload.
st.session_state.setdefault("theme_light", st.query_params.get("theme") == "light")

css_path = os.path.join(os.path.dirname(__file__), "frontend", "styles.css")
if os.path.exists(css_path):
    with open(css_path, "r", encoding="utf-8") as f:
        st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)

if current_mode() == "light":
    st.markdown(light_css(), unsafe_allow_html=True)

# Sidebar Branding
st.sidebar.markdown(
    """
    <div class="brand-container">
        <div class="brand-title"><span class="brand-accent">LogD</span>.Tech</div>
        <div class="brand-subtitle">Security Log Intelligence Platform</div>
    </div>
    """,
    unsafe_allow_html=True
)

# Appearance switch
st.sidebar.markdown('<div class="theme-label">Appearance</div>', unsafe_allow_html=True)
st.sidebar.toggle("☀️ Light mode", key="theme_light")

if st.session_state["theme_light"] and st.query_params.get("theme") != "light":
    st.query_params["theme"] = "light"
elif not st.session_state["theme_light"] and "theme" in st.query_params:
    del st.query_params["theme"]

# Navigation Options
navigation_options = [
    "🏠 Dashboard",
    "📊 SOC Telemetry",
    "📥 Log Ingestion",
    "🔍 Event Explorer",
    "🚨 Threat Detections",
    "📁 Incident Center",
    "⏱️ Timeline Visualizer",
    "🔬 Forensic Evidence",
    "🤖 AI Co-Pilot",
    "⚡ Benchmark Scorecard"
]

if "nav_page" not in st.session_state:
    st.session_state["nav_page"] = "🏠 Dashboard"

if st.session_state["nav_page"] not in navigation_options:
    st.session_state["nav_page"] = "🏠 Dashboard"

# Function to handle radio change
def _on_nav_change():
    st.session_state["nav_page"] = st.session_state["nav_radio"]

current_idx = navigation_options.index(st.session_state["nav_page"])

st.sidebar.markdown('<div class="nav-label">Navigation</div>', unsafe_allow_html=True)

selected_view = st.sidebar.radio(
    "Navigation Menu",
    navigation_options,
    index=current_idx,
    key="nav_radio",
    on_change=_on_nav_change,
    label_visibility="collapsed"
)

# Sidebar Footer
st.sidebar.markdown(
    """
    <div class="sidebar-footer">
        <div class="status-indicator">
            <span class="status-dot"></span> System Operational
        </div>
        <div class="team-credits">
            <strong>Engineered by:</strong><br>
            Ayush Paul &amp; Rishutosh Singh
        </div>
    </div>
    """,
    unsafe_allow_html=True
)

# View Routing within DB Session context
with get_db_session() as session:
    current_page = st.session_state["nav_page"]
    
    if current_page == "🏠 Dashboard":
        render_home_view(session)
    elif current_page == "📊 SOC Telemetry":
        render_overview_view(session)
    elif current_page == "📥 Log Ingestion":
        render_upload_view(session)
    elif current_page == "🔍 Event Explorer":
        render_explorer_view(session)
    elif current_page == "🚨 Threat Detections":
        render_detections_view(session)
    elif current_page == "📁 Incident Center":
        render_incidents_view(session)
    elif current_page == "⏱️ Timeline Visualizer":
        render_timeline_view(session)
    elif current_page == "🔬 Forensic Evidence":
        render_evidence_view(session)
    elif current_page == "🤖 AI Co-Pilot":
        render_ai_copilot_view(session)
    elif current_page == "⚡ Benchmark Scorecard":
        render_evaluation_view(session)
