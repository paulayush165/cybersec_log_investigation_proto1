"""Detection Engine Orchestrator."""
import logging
from typing import List
from backend.models.events import NormalizedEvent
from backend.models.detections import DetectionAlert
from backend.detection.rules import (
    BaseDetectionRule,
    MultipleFailedLoginsRule,
    SuccessAfterRepeatedFailuresRule,
    SuspiciousPrivilegedCommandRule,
    UnauthorizedAccountCreationRule,
    SuspiciousOutboundActivityRule,
    MultiStageKillChainRule
)

logger = logging.getLogger(__name__)


class DetectionEngine:
    """Orchestrates evaluation of deterministic detection rules over normalized events."""

    def __init__(self, rules: List[BaseDetectionRule] = None):
        self.rules: List[BaseDetectionRule] = rules or [
            MultipleFailedLoginsRule(),
            SuccessAfterRepeatedFailuresRule(),
            SuspiciousPrivilegedCommandRule(),
            UnauthorizedAccountCreationRule(),
            SuspiciousOutboundActivityRule(),
            MultiStageKillChainRule()
        ]

    def evaluate(self, events: List[NormalizedEvent], include_ml: bool = True) -> List[DetectionAlert]:
        """Run all registered detection rules over the event stream."""
        if not events:
            return []
        
        events_sorted = sorted(events, key=lambda e: e.timestamp)
        all_alerts: List[DetectionAlert] = []
        
        # 1. Deterministic Security Rules
        for rule in self.rules:
            try:
                alerts = rule.evaluate(events_sorted)
                all_alerts.extend(alerts)
            except Exception as e:
                logger.error(f"Error evaluating rule '{rule.rule_id}': {e}")

        # 2. Statistical & ML Anomaly Detection
        if include_ml:
            try:
                from backend.detection.ml_anomaly import IsolationForestAnomalyDetector
                ml_detector = IsolationForestAnomalyDetector()
                ml_alerts = ml_detector.detect_anomalies(events_sorted)
                all_alerts.extend(ml_alerts)
            except Exception as e:
                logger.error(f"Error evaluating ML anomaly detector: {e}")
                
        logger.info(f"Detection engine generated {len(all_alerts)} alerts across {len(events)} events.")
        return all_alerts
