"""Machine Learning Anomaly Detection using Conditional Isolation Forest."""
import logging
from typing import List, Dict, Any, Tuple
from collections import defaultdict
import uuid
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from backend.config import settings
from backend.models.events import NormalizedEvent, EventAction, SeverityLevel, EventType
from backend.models.detections import DetectionAlert

logger = logging.getLogger(__name__)


class IsolationForestAnomalyDetector:
    """Statistical & ML Anomaly Detector using Isolation Forest on log feature vectors."""

    def __init__(self, min_events: int = None, contamination: float = 0.15):
        self.min_events = min_events or settings.ML_ANOMALY_MIN_EVENTS
        self.contamination = contamination

    def extract_features(self, events: List[NormalizedEvent]) -> Tuple[pd.DataFrame, Dict[str, List[NormalizedEvent]]]:
        """Group events by entity (IP / User) and extract statistical feature vectors."""
        entity_events: Dict[str, List[NormalizedEvent]] = defaultdict(list)
        for e in events:
            key = e.source_ip or e.username or "system"
            entity_events[key].append(e)

        records = []
        for key, ev_list in entity_events.items():
            total_count = len(ev_list)
            failed_count = sum(1 for e in ev_list if e.action == EventAction.FAILED)
            priv_count = sum(1 for e in ev_list if e.event_type == EventType.PRIVILEGE_ESCALATION or e.action == EventAction.COMMAND)
            unique_ports = len(set(e.destination_port for e in ev_list if e.destination_port))
            
            # Off-hours score (00:00 to 06:00 UTC)
            off_hours_count = sum(1 for e in ev_list if 0 <= e.timestamp.hour < 6)
            
            records.append({
                "entity": key,
                "total_events": total_count,
                "failure_ratio": failed_count / total_count if total_count else 0.0,
                "privilege_ratio": priv_count / total_count if total_count else 0.0,
                "unique_ports": unique_ports,
                "off_hours_ratio": off_hours_count / total_count if total_count else 0.0
            })

        df = pd.DataFrame(records)
        return df, entity_events

    def detect_anomalies(self, events: List[NormalizedEvent]) -> List[DetectionAlert]:
        """Train Isolation Forest on event features and return explainable anomaly alerts."""
        if len(events) < self.min_events:
            logger.info(f"Skipping ML Anomaly Detection: Total events ({len(events)}) < minimum threshold ({self.min_events}).")
            return []

        df, entity_events = self.extract_features(events)
        if len(df) < 4:
            # Need at least a few entities to fit an Isolation Forest meaningfully
            logger.info("Not enough distinct entities to fit Isolation Forest.")
            return []

        feature_cols = ["total_events", "failure_ratio", "privilege_ratio", "unique_ports", "off_hours_ratio"]
        X = df[feature_cols].fillna(0)

        try:
            model = IsolationForest(contamination=self.contamination, random_state=42)
            preds = model.fit_predict(X)
            scores = model.decision_function(X)
            
            df["is_anomaly"] = preds  # -1 = anomaly, 1 = normal
            df["anomaly_score"] = scores

            alerts: List[DetectionAlert] = []
            medians = X.median()

            for idx, row in df[df["is_anomaly"] == -1].iterrows():
                entity = row["entity"]
                ev_list = entity_events[entity]
                trigger_ids = [e.event_id for e in ev_list]

                # Identify top contributing features (highest relative deviation from median)
                deviations = {}
                for col in feature_cols:
                    diff = abs(row[col] - medians[col])
                    deviations[col] = diff

                top_features = sorted(deviations.items(), key=lambda x: x[1], reverse=True)[:2]
                explanation_str = "Driven by " + " and ".join(
                    [f"high {feat.replace('_', ' ')} ({row[feat]:.2f} vs median {medians[feat]:.2f})" for feat, _ in top_features]
                )

                alerts.append(
                    DetectionAlert(
                        detection_id=uuid.uuid4(),
                        rule_id="ML-ANOMALY",
                        rule_name="Isolation Forest Anomaly Flag",
                        severity=SeverityLevel.HIGH,
                        mitre_tactic="Defense Evasion",
                        mitre_technique="T1036 - Masquerading",
                        description=f"Statistical anomaly detected for entity '{entity}' (Score: {row['anomaly_score']:.3f}).",
                        trigger_event_ids=trigger_ids,
                        explanation=f"ML Anomaly Isolation Forest: {explanation_str}."
                    )
                )

            logger.info(f"ML Anomaly detector flagged {len(alerts)} outlier entities.")
            return alerts
        except Exception as e:
            logger.error(f"Error during Isolation Forest detection: {e}")
            return []
