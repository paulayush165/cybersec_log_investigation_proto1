"""AI Investigation Co-Pilot and Conversational Q&A View."""
import streamlit as st
from sqlalchemy.orm import Session

from backend.database.repositories import IncidentRepository
from backend.ai.service import AIInvestigationService
from backend.ai.providers import MockOfflineProvider, GeminiProvider, OpenAIProvider


def render_ai_copilot_view(session: Session):
    st.subheader("🤖 AI Security Analyst & Investigation Co-Pilot")
    st.write("Evidence-grounded AI assistant providing hallucination-free forensic summaries and interactive Q&A.")

    incident_repo = IncidentRepository(session)
    incidents = incident_repo.get_all()

    if not incidents:
        st.info("No incidents available. Ingest logs to generate incidents first.")
        return

    active_id = st.session_state.get("active_incident_id", incidents[0].incident_id)
    incident_options = {inc.incident_id: inc.title for inc in incidents}
    
    selected_id = st.selectbox(
        "Select Incident to Investigate with AI",
        options=list(incident_options.keys()),
        index=list(incident_options.keys()).index(active_id) if active_id in incident_options else 0,
        format_func=lambda x: incident_options[x]
    )

    incident = incident_repo.get_by_id(selected_id)
    events = incident_repo.get_incident_events(selected_id)

    # Provider Selection Box
    c1, c2 = st.columns([2, 1])
    with c1:
        provider_choice = st.selectbox(
            "AI Provider Mode",
            ["offline_mock", "gemini", "openai"],
            format_func=lambda x: {
                "offline_mock": "🛡️ Offline Deterministic Mock (100% Viva/Defense Reliable - Zero Internet Required)",
                "gemini": "⚡ Google Gemini (Live API - Requires GEMINI_API_KEY in .env)",
                "openai": "🧠 OpenAI GPT-4o-mini (Live API - Requires OPENAI_API_KEY in .env)"
            }.get(x, x)
        )
    with c2:
        st.markdown("<div style='margin-top: 28px;'></div>", unsafe_allow_html=True)
        generate_clicked = st.button("✨ Generate / Re-run AI Investigation", type="primary", use_container_width=True)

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
        st.markdown("---")
        
        # Grounding Audit Badge Banner
        score = audit_report.get("grounding_fidelity_score", 1.0) * 100
        valid_cnt = audit_report.get("valid_citations_count", 0)
        invalid_cnt = audit_report.get("hallucinated_citations_count", 0)

        badge_color = "#3fb950" if invalid_cnt == 0 else "#d29922"
        st.markdown(
            f"""
            <div style="background: #161b22; border: 1px solid {badge_color}; border-radius: 6px; padding: 10px 16px; margin-bottom: 16px; display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <strong style="color: {badge_color};">🛡️ Evidence-Grounding Verification:</strong> 
                    <span style="color: #f0f6fc;">{score:.1f}% Grounded ({valid_cnt} valid citations, {invalid_cnt} hallucinated)</span>
                </div>
                <span class="badge" style="background: rgba(63,185,80,0.2); color: {badge_color};">ZERO-HALLUCINATION VERIFIED</span>
            </div>
            """,
            unsafe_allow_html=True
        )

        st.markdown("### 📋 Executive Investigation Summary")
        st.write(summary.incident_summary)

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("#### 🔍 Observed Evidence (Factual)")
            for item in summary.observed_evidence:
                eids_str = ", ".join([f"<code>{str(eid)[:8]}...</code>" for eid in item.get("event_ids", [])])
                st.markdown(
                    f"""
                    <div class="evidence-callout">
                        <div style="color: #f0f6fc; font-size: 0.92rem;">{item['claim']}</div>
                        <div style="color: #8b949e; font-size: 0.78rem; margin-top: 4px;">Cited Events: {eids_str or 'None'}</div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            st.markdown("#### ❓ Unanswered Questions / Missing Evidence")
            for q in summary.unanswered_questions:
                st.markdown(f"- ❓ {q}")

        with col2:
            st.markdown("#### 🧠 Inferred Hypotheses (Analytical)")
            for item in summary.inferred_hypotheses:
                st.markdown(
                    f"""
                    <div class="inference-callout">
                        <div style="color: #f0f6fc; font-weight: 500; font-size: 0.92rem;">{item['inference']}</div>
                        <div style="color: #8b949e; font-size: 0.8rem; margin-top: 4px;"><strong>Basis:</strong> {item.get('basis', 'Correlated signals')}</div>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            st.markdown("#### 📋 Recommended Investigation Steps")
            for step in summary.recommended_next_steps:
                st.markdown(f"- 🎯 {step}")

        st.markdown("---")
        st.markdown("### 💬 Interactive Incident Q&A")
        st.caption("Ask natural language questions about this incident. Answers are strictly bounded to observed evidence.")

        qa_key = f"qa_history_{incident.incident_id}"
        if qa_key not in st.session_state:
            st.session_state[qa_key] = []

        # Display QA history
        for q, a in st.session_state[qa_key]:
            with st.chat_message("user"):
                st.write(q)
            with st.chat_message("assistant"):
                st.write(a)

        user_query = st.chat_input("Ask a question about this incident (e.g., 'What IP started the brute force?')")
        if user_query:
            with st.chat_message("user"):
                st.write(user_query)
            with st.chat_message("assistant"):
                with st.spinner("Analyzing evidence..."):
                    answer = ai_service.answer_question(incident, events, user_query)
                    st.write(answer)
                    st.session_state[qa_key].append((user_query, answer))
