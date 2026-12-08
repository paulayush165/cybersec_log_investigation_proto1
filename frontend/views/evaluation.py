"""Performance and Accuracy Benchmark Scorecard View."""
import os
import streamlit as st
import pandas as pd
import plotly.express as px
from sqlalchemy.orm import Session

from backend.parsers.linux_auth import LinuxAuthParser
from backend.normalization.normalizer import EventNormalizer
from backend.detection.engine import DetectionEngine
from backend.correlation.engine import CorrelationEngine
from backend.ai.service import AIInvestigationService
from backend.evaluation.benchmark import BenchmarkEvaluator
from frontend.components import render_metric_card
from frontend.theme import chart_theme


def render_evaluation_view(session: Session):
    st.markdown("<div class='page-title'>⚡ Performance & Accuracy Benchmark</div>", unsafe_allow_html=True)
    st.markdown("<div class='page-caption'>Comprehensive quantitative metrics evaluating threat detection accuracy, latency, and AI citation grounding fidelity against ground-truth datasets.</div>", unsafe_allow_html=True)

    chart = chart_theme()
    evaluator = BenchmarkEvaluator()
    detection_engine = DetectionEngine()
    correlation_engine = CorrelationEngine()
    normalizer = EventNormalizer()

    st.markdown("<div style='margin-top: 1rem;'></div>", unsafe_allow_html=True)
    st.markdown("### 🧪 Benchmark Test Execution")

    if st.button("🚀 Run System Benchmark Suite", type="primary"):
        sample_path = os.path.join(os.path.dirname(__file__), "..", "..", "backend", "sample_data", "linux_auth_attack.log")
        if not os.path.exists(sample_path):
            st.error("Benchmark sample dataset not found.")
            return

        with open(sample_path, "r", encoding="utf-8") as f:
            log_content = f.read()

        with st.spinner("Executing pipeline through parser, detection, correlation, and citation verification engines..."):
            parser = LinuxAuthParser()
            token_dicts = parser.parse_text(log_content)
            events = normalizer.normalize_batch(token_dicts)

            # Ground truth for sample attack log (10 events: 6 brute force + 1 success + 1 session + 1 sudo + 1 useradd)
            y_true = [1, 1, 1, 1, 1, 1, 1, 0, 1, 1]
            
            # Predict
            alerts = detection_engine.evaluate(events)
            flagged_ids = {eid for a in alerts for eid in a.trigger_event_ids}
            y_pred = [1 if e.event_id in flagged_ids else 0 for e in events]

            metrics = evaluator.evaluate_detections(y_true, y_pred)
            latency = evaluator.benchmark_pipeline_latency(events, detection_engine, correlation_engine)
            
            # Correlate and run AI Grounding
            incidents = correlation_engine.correlate(events, alerts)
            ai_service = AIInvestigationService()
            if incidents:
                summary, audit_report = ai_service.investigate_incident(incidents[0], events, save_to_db=False)
            else:
                audit_report = {"grounding_fidelity_score": 1.0, "valid_citations_count": 0, "hallucinated_citations_count": 0}

        st.session_state["benchmark_results"] = {
            "metrics": metrics,
            "latency": latency,
            "audit_report": audit_report
        }

    results = st.session_state.get("benchmark_results")
    if results:
        metrics = results["metrics"]
        latency = results["latency"]
        audit = results["audit_report"]

        # Scorecard Row 1: Detection Metrics
        st.markdown("<div style='margin-top: 1.5rem;'></div>", unsafe_allow_html=True)
        st.markdown("##### 1. Threat Detection Accuracy (Ground Truth Verification)")
        c1, c2, c3, c4 = st.columns(4)
        render_metric_card(c1, f"{metrics['precision'] * 100:.1f}%", "Precision")
        render_metric_card(c2, f"{metrics['recall'] * 100:.1f}%", "Recall")
        render_metric_card(c3, f"{metrics['f1_score'] * 100:.1f}%", "F1-Score")
        render_metric_card(c4, f"{metrics['accuracy'] * 100:.1f}%", "Overall Accuracy")

        # Scorecard Row 2: AI Grounding & Latency
        st.markdown("<div style='margin-top: 1.2rem;'></div>", unsafe_allow_html=True)
        st.markdown("##### 2. AI Evidence Grounding & Pipeline Performance")
        c5, c6, c7, c8 = st.columns(4)
        render_metric_card(c5, f"{audit['grounding_fidelity_score'] * 100:.1f}%", "AI Grounding Score")
        render_metric_card(c6, f"{audit['hallucinated_citations_count']}", "Hallucinated IDs (Target: 0)")
        render_metric_card(c7, f"{latency['total_latency_ms']:.1f} ms", "Pipeline Latency")
        render_metric_card(c8, f"{latency['throughput_events_per_sec']:.0f} ev/s", "Throughput")

        st.markdown("<div style='margin-top: 1.5rem;'></div>", unsafe_allow_html=True)
        col_cm, col_table = st.columns([1, 1])

        with col_cm:
            st.markdown("##### Confusion Matrix")
            cm_df = pd.DataFrame(
                [
                    [metrics["true_negatives"], metrics["false_positives"]],
                    [metrics["false_negatives"], metrics["true_positives"]]
                ],
                index=["Actual Benign", "Actual Attack"],
                columns=["Pred Benign", "Pred Attack"]
            )
            fig_cm = px.imshow(
                cm_df,
                text_auto=True,
                color_continuous_scale="Blues",
                title="Detection Classification Matrix"
            )
            fig_cm.update_layout(
                margin=dict(l=20, r=20, t=40, b=20),
                paper_bgcolor="rgba(0,0,0,0)",
                font=dict(color=chart["text"], family=chart["font"]),
                title=dict(font=dict(color=chart["strong"], size=14))
            )
            fig_cm.update_traces(textfont=dict(color=chart["strong"]))
            st.plotly_chart(fig_cm, use_container_width=True)

        with col_table:
            st.markdown("##### Benchmark Performance Metrics Table")
            summary_table = pd.DataFrame([
                {"Metric": "True Positives (TP)", "Value": str(metrics["true_positives"])},
                {"Metric": "False Positives (FP)", "Value": str(metrics["false_positives"])},
                {"Metric": "True Negatives (TN)", "Value": str(metrics["true_negatives"])},
                {"Metric": "False Negatives (FN)", "Value": str(metrics["false_negatives"])},
                {"Metric": "Verified AI Event Citations", "Value": str(audit["valid_citations_count"])},
                {"Metric": "Hallucinated Event Citations", "Value": str(audit["hallucinated_citations_count"])},
                {"Metric": "Detection Engine Latency", "Value": f"{latency['detection_latency_ms']} ms"},
                {"Metric": "Correlation Engine Latency", "Value": f"{latency['correlation_latency_ms']} ms"}
            ])
            st.dataframe(summary_table, use_container_width=True, hide_index=True)
    else:
        st.info("Click **Run System Benchmark Suite** above to evaluate the platform against benchmark ground truth.")
