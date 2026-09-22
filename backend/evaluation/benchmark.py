"""Academic Benchmark Evaluation Engine."""
import time
from typing import List, Dict, Any, Set
import uuid
import numpy as np
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix

from backend.models.events import NormalizedEvent
from backend.models.detections import DetectionAlert
from backend.models.incidents import Incident, AIInvestigationSummary
from backend.detection.engine import DetectionEngine
from backend.correlation.engine import CorrelationEngine
from backend.ai.validator import GroundingValidator


class BenchmarkEvaluator:
    """Computes academic metrics: Precision, Recall, F1, Grounding Ratio, and Latency."""

    @staticmethod
    def evaluate_detections(
        y_true: List[int],
        y_pred: List[int]
    ) -> Dict[str, Any]:
        """
        Evaluate binary classification metrics on detection accuracy.
        y_true: List of ground-truth binary labels (1=malicious/attack, 0=benign)
        y_pred: List of predicted binary labels
        """
        if not y_true or not y_pred or len(y_true) != len(y_pred):
            return {
                "precision": 0.0,
                "recall": 0.0,
                "f1_score": 0.0,
                "true_positives": 0,
                "false_positives": 0,
                "true_negatives": 0,
                "false_negatives": 0
            }

        cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
        tn, fp, fn, tp = cm.ravel() if cm.size == 4 else (0, 0, 0, 0)

        prec = precision_score(y_true, y_pred, zero_division=0)
        rec = recall_score(y_true, y_pred, zero_division=0)
        f1 = f1_score(y_true, y_pred, zero_division=0)

        return {
            "precision": round(float(prec), 3),
            "recall": round(float(rec), 3),
            "f1_score": round(float(f1), 3),
            "true_positives": int(tp),
            "false_positives": int(fp),
            "true_negatives": int(tn),
            "false_negatives": int(fn),
            "accuracy": round(float((tp + tn) / len(y_true)), 3)
        }

    @staticmethod
    def evaluate_ai_grounding(
        summary: AIInvestigationSummary,
        valid_event_ids: Set[uuid.UUID]
    ) -> Dict[str, Any]:
        """Evaluate evidence-grounding citation fidelity."""
        _, report = GroundingValidator.verify_and_filter_summary(summary, valid_event_ids)
        return report

    @staticmethod
    def benchmark_pipeline_latency(
        events: List[NormalizedEvent],
        detection_engine: DetectionEngine,
        correlation_engine: CorrelationEngine
    ) -> Dict[str, float]:
        """Measure latency across detection and correlation stages."""
        start_det = time.perf_counter()
        alerts = detection_engine.evaluate(events)
        det_time_ms = (time.perf_counter() - start_det) * 1000

        start_corr = time.perf_counter()
        incidents = correlation_engine.correlate(events, alerts)
        corr_time_ms = (time.perf_counter() - start_corr) * 1000

        events_per_sec = (len(events) / (det_time_ms / 1000)) if det_time_ms > 0 else 0

        return {
            "event_count": len(events),
            "detection_latency_ms": round(det_time_ms, 2),
            "correlation_latency_ms": round(corr_time_ms, 2),
            "total_latency_ms": round(det_time_ms + corr_time_ms, 2),
            "throughput_events_per_sec": round(events_per_sec, 1)
        }
