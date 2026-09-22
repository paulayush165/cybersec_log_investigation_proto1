"""Incident lifecycle and aggregation service."""
import uuid
import logging
from typing import List, Optional, Tuple
from sqlalchemy.orm import Session

from backend.models.events import NormalizedEvent
from backend.models.detections import DetectionAlert
from backend.models.incidents import Incident, IncidentStatus
from backend.correlation.engine import CorrelationEngine
from backend.database.repositories import IncidentRepository, DetectionRepository, EventRepository
from backend.incidents.evidence import EvidenceService

logger = logging.getLogger(__name__)


class IncidentService:
    """Service managing incident processing, correlation, and persistence."""

    def __init__(self, session: Session, correlation_window_minutes: int = 15):
        self.session = session
        self.incident_repo = IncidentRepository(session)
        self.detection_repo = DetectionRepository(session)
        self.event_repo = EventRepository(session)
        self.correlation_engine = CorrelationEngine(window_minutes=correlation_window_minutes)

    def process_and_correlate(
        self,
        events: List[NormalizedEvent],
        alerts: List[DetectionAlert]
    ) -> List[Incident]:
        """Correlate alerts and persist incidents."""
        # Save alerts
        if alerts:
            self.detection_repo.save_batch(alerts)

        # Run correlation
        incidents = self.correlation_engine.correlate(events, alerts)

        # Save incidents
        for inc in incidents:
            self.incident_repo.save(inc)

        return incidents

    def get_all_incidents(self) -> List[Incident]:
        """Fetch all incidents."""
        return self.incident_repo.get_all()

    def get_incident_details(self, incident_id: uuid.UUID) -> Optional[Tuple[Incident, List[NormalizedEvent]]]:
        """Fetch an incident and all its constituent normalized events."""
        incident = self.incident_repo.get_by_id(incident_id)
        if not incident:
            return None
        events = self.incident_repo.get_incident_events(incident_id)
        return incident, events

    def update_status(self, incident_id: uuid.UUID, status: IncidentStatus) -> Optional[Incident]:
        """Update incident investigation status."""
        incident = self.incident_repo.get_by_id(incident_id)
        if not incident:
            return None
        incident.status = status
        self.incident_repo.save(incident)
        return incident
