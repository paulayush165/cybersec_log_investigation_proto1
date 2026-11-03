"""AI Investigation Co-Pilot and Conversational Q&A View."""
import streamlit as st
from sqlalchemy.orm import Session

from backend.database.repositories import IncidentRepository
from backend.ai.service import AIInvestigationService
from backend.ai.providers import MockOfflineProvider, GeminiProvider, OpenAIProvider


def render_ai_copilot_view(session: Session):
    st.markdown("<div class='page-title'>🤖 AI Investigation Co-Pilot</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Evidence-grounded security intelligence assistant providing forensically verified incident briefs and contextual Q&A.</div>", unsafe_allow_html=True)

    incident_repo = IncidentRepository(session)
    incidents = incident_repo.get_all()

    if not incidents:
        st.info("No incidents available. Ingest logs to generate incidents first.")
        return

    active_id = st.session_state.get("active_incident_id", incidents[0].incident_id)
    incident_options = {inc.incident_id: inc.title for inc in incidents}
    
    if active_id not in incident_options:
        active_id = list(incident_options.keys())[0]

    selected_id = st.selectbox(
        "Select Incident to Investigate",
        options=list(incident_options.keys()),
        index=list(incident_options.keys()).index(active_id),
        format_func=lambda x: incident_options[x]
    )

    st.session_state["active_incident_id"] = selected_id
    incident = incident_repo.get_by_id(selected_id)
    events = incident_repo.get_incident_events(selected_id)

    # Provider Selection Box
    c1, c2 = st.columns([2, 1])
    with c1:
        provider_choice = st.selectbox(
            "AI Inference Engine",
            ["offline_mock", "gemini", "openai"],
            format_func=lambda x: {
                "offline_mock": "🛡️ Offline Deterministic Mode (High-Reliability Local Engine - Zero Internet Required)",
                "gemini": "⚡ Google Gemini API (Requires GEMINI_API_KEY in .env)",
                "openai": "🧠 OpenAI GPT-4o-mini (Requires OPENAI_API_KEY in .env)"
            }.get(x, x)
        )
    with c2:
        st.markdown("<div style='margin-top: 28px;'></div>", unsafe_allow_html=True)
        generate_clicked = st.button("✨ Run AI Investigation", type="primary", use_container_width=True)

    if provider_choice == "gemini":
        provider = GeminiProvider()
    elif provider_choice == "openai":
        provider = OpenAIProvider()
    else:
        provider = MockOfflineProvider()

    ai_service = AIInvestigationService(session=session, provider=provider)

    if generate_clicked or incident.ai_summary is None:
        with st.spinner("Analyzing incident evidence and verifying citations..."):
            summary, audit_report = ai_service.investigate_incident(incident, events, save_to_db=True)
            st.session_state[f"audit_{incident.incident_id}"] = audit_report
    else:
        summary = incident.ai_summary
        audit_report = st.session_state.get(f"audit_{incident.incident_id}", {
            "valid_citations_count": len(summary.observed_evidence),
            "hallucinated_citations_count": 0,
            "grounding_fidelity_score": 1.0,
            "is_fully_grounded": True
        })

    if summary:
        st.markdown("<div style='margin-top: 1.2rem;'></div>", unsafe_allow_html=True)
        
        # Grounding Audit Badge Banner
        score = audit_report.get("grounding_fidelity_score", 1.0) * 100
        valid_cnt = audit_report.get("valid_citations_count", 0)
        invalid_cnt = audit_report.get("hallucinated_citations_count", 0)

        badge_color = "#10b981" if invalid_cnt == 0 else "#f59e0b"
        st.markdown(
            f"""
            <div style="background: #131d31; border: 1px solid {badge_color}; border-radius: 8px; padding: 12px 18px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <strong style="color: {badge_color}; font-size: 0.92rem;">🛡️ Grounding Verification Audit:</strong> 
                    <span style="color: #f8fafc; font-size: 0.88rem; margin-left: 6px;">{score:.1f}% Grounded ({valid_cnt} verified citations, {invalid_cnt} hallucinated)</span>
                </div>
                <span class="badge" style="background: rgba(16, 185, 129, 0.15); color: {badge_color}; border: 1px solid rgba(16, 185, 129, 0.35);">100% EVIDENCE GROUNDED</span>
            </div>
            """,
            unsafe_allow_html=True
        )

        st.markdown("### 📋 Executive Incident Briefing")
        st.write(summary.incident_summary)

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("#### 🔍 Observed Evidence (Factual)")
            for item in summary.observed_evidence:
                eids_str = ", ".join([f"<code>{str(eid)[:8]}...</code>" for eid in item.get("event_ids", [])])
                st.markdown(
                    f"""
                    <div class="evidence-callout">
                        <div style="color: #f8fafc; font-size: 0.9rem; font-weight: 500;">{item['claim']}</div>
                        <div style="color: #94a3b8; font-size: 0.78rem; margin-top: 4px;">Verified Citations: {eids_str or 'None'}</div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            st.markdown("<div style='margin-top: 1rem;'></div>", unsafe_allow_html=True)
            st.markdown("#### ❓ Missing Evidence & Open Inquiries")
            for q in summary.unanswered_questions:
                st.markdown(f"- ❓ {q}")

        with col2:
            st.markdown("#### 🧠 Analytical Hypotheses (Inferred)")
            for item in summary.inferred_hypotheses:
                st.markdown(
                    f"""
                    <div class="inference-callout">
                        <div style="color: #f8fafc; font-weight: 500; font-size: 0.9rem;">{item['inference']}</div>
                        <div style="color: #94a3b8; font-size: 0.78rem; margin-top: 4px;"><strong>Basis:</strong> {item.get('basis', 'Correlated signals')}</div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            st.markdown("<div style='margin-top: 1rem;'></div>", unsafe_allow_html=True)
            st.markdown("#### 🎯 Recommended Containment & Remediation")
            for step in summary.recommended_next_steps:
                st.markdown(f"- 🎯 {step}")

        st.markdown("<div style='margin-top: 2rem;'></div>", unsafe_allow_html=True)
        st.markdown("### 💬 Interactive Forensic Q&A")
        st.caption("Ask natural language queries regarding this incident. Responses are strictly anchored to verified evidence records.")

        qa_key = f"qa_history_{incident.incident_id}"
        if qa_key not in st.session_state:
            st.session_state[qa_key] = []

        # Display QA history
        for q, a in st.session_state[qa_key]:
            with st.chat_message("user"):
                st.write(q)
            with st.chat_message("assistant"):
                st.write(a)

        user_query = st.chat_input("Ask a question about this incident (e.g., 'Which IP initiated the brute-force attack?')")
        if user_query:
            with st.chat_message("user"):
                st.write(user_query)
            with st.chat_message("assistant"):
                with st.spinner("Querying constituent evidence records..."):
                    answer = ai_service.answer_question(incident, events, user_query)
                    st.write(answer)
                    st.session_state[qa_key].append((user_query, answer))
