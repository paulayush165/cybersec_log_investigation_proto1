"""Unit tests for Event, Detection, and Incident Repositories."""
import uuid
from datetime import datetime, timezone
from backend.models.events import (
    NormalizedEvent,
    SeverityLevel,
    SourceType,
    EventType,
    EventAction
)
from backend.models.detections import DetectionAlert
from backend.models.incidents import (
    Incident,
    IncidentStatus,
    InvolvedEntity,
    AIInvestigationSummary
)
from backend.database.repositories import (
    EventRepository,
    DetectionRepository,
    IncidentRepository
)


def test_event_repository_crud(db_session):
    repo = EventRepository(db_session)
    
    event = NormalizedEvent(
        event_id=uuid.uuid4(),
        timestamp=datetime.now(timezone.utc),
        source_type=SourceType.LINUX_AUTH,
        event_type=EventType.AUTHENTICATION,
        severity=SeverityLevel.HIGH,
        username="test_admin",
        source_ip="192.168.1.100",
        action=EventAction.FAILED,
        message="Failed password for test_admin",
        raw_log="Oct 12 10:00:00 server sshd[123]: Failed password for test_admin"
    )
    
    # Save event
    repo.save(event)
    
    # Fetch by id
    fetched = repo.get_by_id(event.event_id)
    assert fetched is not None
    assert fetched.username == "test_admin"
    assert fetched.source_ip == "192.168.1.100"
    assert fetched.severity == SeverityLevel.HIGH
    
    # Filter
    filtered = repo.filter_events(username="admin")
    assert len(filtered) == 1
    assert repo.count() == 1


def test_detection_repository_crud(db_session):
    repo = DetectionRepository(db_session)
    event_id1 = uuid.uuid4()
    
    alert = DetectionAlert(
        rule_id="DET-001",
        rule_name="Multiple Failed Logins",
        severity=SeverityLevel.MEDIUM,
        mitre_tactic="Initial Access",
        mitre_technique="T1110",
        description="5 failed logins observed",
        trigger_event_ids=[event_id1],
        explanation="Triggered because 5 failures occurred within 5 minutes"
    )
    
    repo.save(alert)
    alerts = repo.get_all()
    assert len(alerts) == 1
    assert alerts[0].rule_id == "DET-001"
    assert str(alerts[0].trigger_event_ids[0]) == str(event_id1)


def test_incident_repository_crud(db_session):
    event_repo = EventRepository(db_session)
    incident_repo = IncidentRepository(db_session)
    
    event = NormalizedEvent(
        source_type=SourceType.LINUX_AUTH,
        event_type=EventType.AUTHENTICATION,
        severity=SeverityLevel.HIGH,
        username="root",
        source_ip="10.0.0.5",
        action=EventAction.FAILED,
        message="Failed password for root",
        raw_log="Oct 12 10:00:00 server sshd[123]: Failed password for root"
    )
    event_repo.save(event)
    
    incident = Incident(
        title="SSH Brute Force Attack",
        severity=SeverityLevel.HIGH,
        status=IncidentStatus.OPEN,
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        involved_entities=[
            InvolvedEntity(entity_type="ip", entity_value="10.0.0.5", role="attacker"),
            InvolvedEntity(entity_type="user", entity_value="root", role="target")
        ],
        related_event_ids=[event.event_id],
        detection_reasons=["DET-001: 5 failed attempts"],
        confidence=0.9
    )
    
    incident_repo.save(incident)
    
    fetched = incident_repo.get_by_id(incident.incident_id)
    assert fetched is not None
    assert fetched.title == "SSH Brute Force Attack"
    assert len(fetched.related_event_ids) == 1
    assert fetched.related_event_ids[0] == event.event_id
    
    # Check incident constituent events retrieval
    constituent_events = incident_repo.get_incident_events(incident.incident_id)
    assert len(constituent_events) == 1
    assert constituent_events[0].username == "root"
