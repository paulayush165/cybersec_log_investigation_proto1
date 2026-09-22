"""Unit tests for Correlation Engine and Incident Service."""
from datetime import datetime, timezone, timedelta
import uuid

from backend.models.events import NormalizedEvent, SourceType, EventType, SeverityLevel, EventAction
from backend.models.detections import DetectionAlert
from backend.models.incidents import IncidentStatus
from backend.correlation.engine import CorrelationEngine
from backend.incidents.service import IncidentService
from backend.database.repositories import EventRepository


def test_correlation_engine_merges_related_alerts():
    engine = CorrelationEngine(window_minutes=15)
    base_time = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
    
    event1 = NormalizedEvent(
        event_id=uuid.uuid4(),
        timestamp=base_time,
        source_type=SourceType.LINUX_AUTH,
        event_type=EventType.AUTHENTICATION,
        action=EventAction.FAILED,
        source_ip="192.168.1.50",
        username="admin",
        message="Failed password",
        raw_log="log 1"
    )
    event2 = NormalizedEvent(
        event_id=uuid.uuid4(),
        timestamp=base_time + timedelta(minutes=2),
        source_type=SourceType.LINUX_AUTH,
        event_type=EventType.AUTHENTICATION,
        action=EventAction.ACCEPTED,
        source_ip="192.168.1.50",
        username="admin",
        message="Accepted password",
        raw_log="log 2"
    )
    
    alert1 = DetectionAlert(
        rule_id="DET-001",
        rule_name="Multiple Failed Logins",
        severity=SeverityLevel.MEDIUM,
        mitre_tactic="Credential Access",
        description="5 failed logins",
        trigger_event_ids=[event1.event_id],
        explanation="Threshold met"
    )
    alert2 = DetectionAlert(
        rule_id="DET-002",
        rule_name="Successful Auth After Failures",
        severity=SeverityLevel.HIGH,
        mitre_tactic="Initial Access",
        description="Success after failure",
        trigger_event_ids=[event1.event_id, event2.event_id],
        explanation="Spraying success"
    )
    
    incidents = engine.correlate([event1, event2], [alert1, alert2])
    
    assert len(incidents) == 1
    assert incidents[0].severity == SeverityLevel.HIGH
    assert len(incidents[0].involved_entities) >= 1
    assert len(incidents[0].detection_reasons) == 2


def test_incident_service_end_to_end(db_session):
    event_repo = EventRepository(db_session)
    incident_service = IncidentService(db_session)
    base_time = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
    
    ev = NormalizedEvent(
        event_id=uuid.uuid4(),
        timestamp=base_time,
        source_type=SourceType.LINUX_AUTH,
        event_type=EventType.AUTHENTICATION,
        action=EventAction.FAILED,
        source_ip="10.0.0.99",
        username="root",
        message="Failed password",
        raw_log="log line"
    )
    event_repo.save(ev)
    
    alert = DetectionAlert(
        rule_id="DET-001",
        rule_name="Brute Force Alert",
        severity=SeverityLevel.MEDIUM,
        description="Multiple failures",
        trigger_event_ids=[ev.event_id],
        explanation="Threshold reached"
    )
    
    incidents = incident_service.process_and_correlate([ev], [alert])
    assert len(incidents) == 1
    
    # Retrieve incident details
    inc, events = incident_service.get_incident_details(incidents[0].incident_id)
    assert inc is not None
    assert len(events) == 1
    assert events[0].source_ip == "10.0.0.99"
    
    # Update status
    updated = incident_service.update_status(inc.incident_id, IncidentStatus.INVESTIGATING)
    assert updated.status == IncidentStatus.INVESTIGATING
