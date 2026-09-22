"""Unit tests for Evidence Sampling and AI Grounding Validation."""
from datetime import datetime, timezone, timedelta
import uuid

from backend.models.events import NormalizedEvent, SourceType, EventType, SeverityLevel, EventAction
from backend.models.incidents import Incident, AIInvestigationSummary
from backend.incidents.evidence import EvidenceService
from backend.ai.validator import GroundingValidator
from backend.ai.providers import MockOfflineProvider
from backend.ai.service import AIInvestigationService


def test_evidence_service_sampling():
    base_time = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
    events = [
        NormalizedEvent(
            event_id=uuid.uuid4(),
            timestamp=base_time + timedelta(seconds=i*10),
            source_type=SourceType.LINUX_AUTH,
            event_type=EventType.AUTHENTICATION,
            severity=SeverityLevel.CRITICAL if i in [5, 25] else SeverityLevel.INFO,
            action=EventAction.FAILED,
            message=f"Event {i}",
            raw_log="log"
        )
        for i in range(50)  # 50 events
    ]
    
    incident = Incident(
        title="Test Incident",
        severity=SeverityLevel.HIGH,
        related_event_ids=[events[5].event_id, events[25].event_id]
    )
    
    pivotal = EvidenceService.get_pivotal_evidence(incident, events, max_events=15)
    assert len(pivotal) == 15
    pivotal_ids = {e.event_id for e in pivotal}
    assert events[5].event_id in pivotal_ids
    assert events[25].event_id in pivotal_ids


def test_grounding_validator_catches_hallucinated_ids():
    valid_id1 = uuid.uuid4()
    valid_id2 = uuid.uuid4()
    fake_id = uuid.uuid4()
    
    summary = AIInvestigationSummary(
        incident_summary=f"Incident involving valid event [event_id: {valid_id1}] and fake event [event_id: {fake_id}].",
        observed_evidence=[
            {"claim": "Real evidence claim", "event_ids": [valid_id1, valid_id2]},
            {"claim": "Fake evidence claim", "event_ids": [fake_id]}
        ],
        inferred_hypotheses=[],
        mitre_mapping=[],
        affected_entities=[],
        unanswered_questions=[],
        recommended_next_steps=[]
    )
    
    cleaned, report = GroundingValidator.verify_and_filter_summary(summary, {valid_id1, valid_id2})
    
    assert report["hallucinated_citations_count"] >= 1
    assert report["valid_citations_count"] >= 2
    assert report["is_fully_grounded"] is False
    # Check that fake_id was removed from observed evidence items
    for item in cleaned.observed_evidence:
        assert fake_id not in item["event_ids"]


def test_mock_offline_ai_investigation_service():
    provider = MockOfflineProvider()
    service = AIInvestigationService(provider=provider)
    
    event1 = NormalizedEvent(
        event_id=uuid.uuid4(),
        timestamp=datetime.now(timezone.utc),
        source_type=SourceType.LINUX_AUTH,
        event_type=EventType.AUTHENTICATION,
        severity=SeverityLevel.HIGH,
        action=EventAction.FAILED,
        source_ip="192.168.1.50",
        username="admin",
        message="Failed password",
        raw_log="raw"
    )
    incident = Incident(
        title="SSH Brute Force",
        severity=SeverityLevel.HIGH,
        related_event_ids=[event1.event_id],
        detection_reasons=["DET-001: 5 failures"]
    )
    
    summary, audit = service.investigate_incident(incident, [event1], save_to_db=False)
    
    assert summary is not None
    assert audit["is_fully_grounded"] is True
    assert len(summary.observed_evidence) >= 1
    assert len(summary.inferred_hypotheses) >= 1
    assert "T1110" in summary.mitre_mapping[0]
