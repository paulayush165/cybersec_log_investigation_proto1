"""Unit tests for ML Anomaly Detection."""
from datetime import datetime, timezone, timedelta
import uuid

from backend.models.events import NormalizedEvent, SourceType, EventType, SeverityLevel, EventAction
from backend.detection.ml_anomaly import IsolationForestAnomalyDetector


def test_ml_anomaly_detector_skips_small_sample():
    detector = IsolationForestAnomalyDetector(min_events=20)
    # Only 5 events
    events = [
        NormalizedEvent(
            event_id=uuid.uuid4(),
            timestamp=datetime.now(timezone.utc),
            source_type=SourceType.LINUX_AUTH,
            event_type=EventType.AUTHENTICATION,
            action=EventAction.FAILED,
            message="Failed",
            raw_log="raw"
        )
        for _ in range(5)
    ]
    alerts = detector.detect_anomalies(events)
    assert len(alerts) == 0


def test_ml_anomaly_detector_flags_outlier_entity():
    detector = IsolationForestAnomalyDetector(min_events=20, contamination=0.2)
    base_time = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
    
    events = []
    # 3 normal entities with mostly accepted logins
    for i in range(3):
        ip = f"192.168.1.{10 + i}"
        for j in range(8):
            events.append(
                NormalizedEvent(
                    event_id=uuid.uuid4(),
                    timestamp=base_time + timedelta(minutes=j),
                    source_type=SourceType.LINUX_AUTH,
                    event_type=EventType.AUTHENTICATION,
                    action=EventAction.ACCEPTED,
                    source_ip=ip,
                    username=f"user_{i}",
                    message="Accepted password",
                    raw_log="raw"
                )
            )
            
    # 1 abnormal attacker entity with massive failures and off-hours activity
    attacker_ip = "192.168.1.185"
    for k in range(15):
        events.append(
            NormalizedEvent(
                event_id=uuid.uuid4(),
                timestamp=datetime(2026, 10, 12, 3, k, 0, tzinfo=timezone.utc),  # 03:00 AM (off hours)
                source_type=SourceType.LINUX_AUTH,
                event_type=EventType.AUTHENTICATION,
                action=EventAction.FAILED,
                source_ip=attacker_ip,
                username="admin",
                destination_port=4444 + k,
                message="Failed password",
                raw_log="raw"
            )
        )
        
    alerts = detector.detect_anomalies(events)
    assert len(alerts) >= 1
    flagged_entities = [a.description for a in alerts]
    assert any(attacker_ip in desc for desc in flagged_entities)
    assert "ML Anomaly Isolation Forest" in alerts[0].explanation
