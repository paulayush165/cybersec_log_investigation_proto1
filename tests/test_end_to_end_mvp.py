"""End-to-End Vertical Slice MVP Integration Test."""
import os
import pytest

from backend.parsers.linux_auth import LinuxAuthParser
from backend.normalization.normalizer import EventNormalizer
from backend.detection.engine import DetectionEngine
from backend.incidents.service import IncidentService
from backend.database.repositories import EventRepository, DetectionRepository, IncidentRepository
from backend.models.events import SeverityLevel


def test_end_to_end_vertical_slice(db_session):
    # 1. Load sample log file
    sample_path = os.path.join(os.path.dirname(__file__), "..", "backend", "sample_data", "linux_auth_attack.log")
    assert os.path.exists(sample_path)
    
    with open(sample_path, "r", encoding="utf-8") as f:
        log_content = f.read()
    
    # 2. Parse
    parser = LinuxAuthParser()
    token_dicts = parser.parse_text(log_content)
    assert len(token_dicts) == 10
    
    # 3. Normalize
    normalizer = EventNormalizer()
    events = normalizer.normalize_batch(token_dicts)
    assert len(events) == 10
    
    # 4. Persist
    event_repo = EventRepository(db_session)
    event_repo.save_batch(events)
    assert event_repo.count() == 10
    
    # 5. Detect
    engine = DetectionEngine()
    alerts = engine.evaluate(events)
    assert len(alerts) >= 3  # DET-001, DET-002, DET-003, DET-004, DET-006
    
    rule_ids = [a.rule_id for a in alerts]
    assert "DET-001" in rule_ids
    assert "DET-002" in rule_ids
    assert "DET-003" in rule_ids
    assert "DET-004" in rule_ids
    assert "DET-006" in rule_ids
    
    # 6. Correlate & Aggregate into Incidents
    incident_service = IncidentService(db_session)
    incidents = incident_service.process_and_correlate(events, alerts)
    
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.severity == SeverityLevel.CRITICAL
    assert len(inc.involved_entities) >= 2
    assert len(inc.related_event_ids) >= 5
    
    # 7. Verify constituent events retrieval
    constituent_events = incident_service.incident_repo.get_incident_events(inc.incident_id)
    assert len(constituent_events) >= 5
