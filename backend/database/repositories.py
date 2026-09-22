"""Repositories for Event, Detection, and Incident database operations."""
import uuid
from datetime import datetime
from typing import List, Optional, Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import desc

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
from backend.database.models import (
    EventORM,
    DetectionORM,
    IncidentORM,
    incident_events_association
)


class EventRepository:
    """Repository for persisting and querying normalized log events."""

    def __init__(self, session: Session):
        self.session = session

    def save(self, event: NormalizedEvent) -> NormalizedEvent:
        """Persist a single normalized event."""
        orm_event = EventORM(
            event_id=str(event.event_id),
            timestamp=event.timestamp,
            source_type=event.source_type.value,
            event_type=event.event_type.value,
            severity=event.severity.value,
            username=event.username,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            source_port=event.source_port,
            destination_port=event.destination_port,
            protocol=event.protocol,
            action=event.action.value,
            message=event.message,
            raw_log=event.raw_log,
            parser_metadata=event.parser_metadata
        )
        self.session.merge(orm_event)
        self.session.flush()
        return event

    def save_batch(self, events: List[NormalizedEvent]) -> int:
        """Persist a list of normalized events in bulk."""
        for event in events:
            orm_event = EventORM(
                event_id=str(event.event_id),
                timestamp=event.timestamp,
                source_type=event.source_type.value,
                event_type=event.event_type.value,
                severity=event.severity.value,
                username=event.username,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                source_port=event.source_port,
                destination_port=event.destination_port,
                protocol=event.protocol,
                action=event.action.value,
                message=event.message,
                raw_log=event.raw_log,
                parser_metadata=event.parser_metadata
            )
            self.session.merge(orm_event)
        self.session.flush()
        return len(events)

    def get_by_id(self, event_id: uuid.UUID) -> Optional[NormalizedEvent]:
        """Fetch an event by its UUID."""
        orm_event = self.session.query(EventORM).filter(EventORM.event_id == str(event_id)).first()
        if not orm_event:
            return None
        return self._to_domain(orm_event)

    def get_all(self, limit: int = 1000, offset: int = 0) -> List[NormalizedEvent]:
        """Retrieve paginated events ordered chronologically."""
        orm_events = self.session.query(EventORM).order_by(EventORM.timestamp.asc()).offset(offset).limit(limit).all()
        return [self._to_domain(e) for e in orm_events]

    def count(self) -> int:
        """Count total events stored."""
        return self.session.query(EventORM).count()

    def filter_events(
        self,
        source_type: Optional[str] = None,
        severity: Optional[str] = None,
        username: Optional[str] = None,
        source_ip: Optional[str] = None,
        limit: int = 500
    ) -> List[NormalizedEvent]:
        """Filter events by attributes."""
        query = self.session.query(EventORM)
        if source_type:
            query = query.filter(EventORM.source_type == source_type)
        if severity:
            query = query.filter(EventORM.severity == severity)
        if username:
            query = query.filter(EventORM.username.ilike(f"%{username}%"))
        if source_ip:
            query = query.filter(EventORM.source_ip == source_ip)
        
        orm_events = query.order_by(EventORM.timestamp.asc()).limit(limit).all()
        return [self._to_domain(e) for e in orm_events]

    def _to_domain(self, orm_event: EventORM) -> NormalizedEvent:
        return NormalizedEvent(
            event_id=uuid.UUID(orm_event.event_id),
            timestamp=orm_event.timestamp,
            source_type=SourceType(orm_event.source_type),
            event_type=EventType(orm_event.event_type),
            severity=SeverityLevel(orm_event.severity),
            username=orm_event.username,
            source_ip=orm_event.source_ip,
            destination_ip=orm_event.destination_ip,
            source_port=orm_event.source_port,
            destination_port=orm_event.destination_port,
            protocol=orm_event.protocol,
            action=EventAction(orm_event.action),
            message=orm_event.message,
            raw_log=orm_event.raw_log,
            parser_metadata=orm_event.parser_metadata or {}
        )


class DetectionRepository:
    """Repository for persisting and querying threat detection alerts."""

    def __init__(self, session: Session):
        self.session = session

    def save(self, alert: DetectionAlert) -> DetectionAlert:
        orm_alert = DetectionORM(
            detection_id=str(alert.detection_id),
            rule_id=alert.rule_id,
            rule_name=alert.rule_name,
            severity=alert.severity.value,
            mitre_tactic=alert.mitre_tactic,
            mitre_technique=alert.mitre_technique,
            description=alert.description,
            trigger_event_ids=[str(e_id) for e_id in alert.trigger_event_ids],
            explanation=alert.explanation,
            detected_at=alert.detected_at
        )
        self.session.merge(orm_alert)
        self.session.flush()
        return alert

    def save_batch(self, alerts: List[DetectionAlert]) -> int:
        for alert in alerts:
            self.save(alert)
        self.session.flush()
        return len(alerts)

    def get_all(self, limit: int = 500) -> List[DetectionAlert]:
        orm_alerts = self.session.query(DetectionORM).order_by(desc(DetectionORM.detected_at)).limit(limit).all()
        return [self._to_domain(a) for a in orm_alerts]

    def _to_domain(self, orm_alert: DetectionORM) -> DetectionAlert:
        return DetectionAlert(
            detection_id=uuid.UUID(orm_alert.detection_id),
            rule_id=orm_alert.rule_id,
            rule_name=orm_alert.rule_name,
            severity=SeverityLevel(orm_alert.severity),
            mitre_tactic=orm_alert.mitre_tactic,
            mitre_technique=orm_alert.mitre_technique,
            description=orm_alert.description,
            trigger_event_ids=[uuid.UUID(i) for i in (orm_alert.trigger_event_ids or [])],
            explanation=orm_alert.explanation,
            detected_at=orm_alert.detected_at
        )


class IncidentRepository:
    """Repository for managing Incidents and their associated events."""

    def __init__(self, session: Session):
        self.session = session

    def save(self, incident: Incident) -> Incident:
        orm_incident = IncidentORM(
            incident_id=str(incident.incident_id),
            title=incident.title,
            severity=incident.severity.value,
            status=incident.status.value,
            first_seen=incident.first_seen,
            last_seen=incident.last_seen,
            involved_entities=[e.model_dump() for e in incident.involved_entities],
            detection_reasons=incident.detection_reasons,
            confidence=incident.confidence,
            mitre_tactics=incident.mitre_tactics,
            ai_summary=incident.ai_summary.model_dump() if incident.ai_summary else None,
            created_at=incident.created_at,
            updated_at=incident.updated_at
        )
        self.session.merge(orm_incident)
        
        # Associate events in join table
        for idx, event_id in enumerate(incident.related_event_ids):
            # Check if association already exists
            exists = self.session.execute(
                incident_events_association.select().where(
                    (incident_events_association.c.incident_id == str(incident.incident_id)) &
                    (incident_events_association.c.event_id == str(event_id))
                )
            ).first()
            if not exists:
                self.session.execute(
                    incident_events_association.insert().values(
                        incident_id=str(incident.incident_id),
                        event_id=str(event_id),
                        stage_order=idx
                    )
                )
        self.session.flush()
        return incident

    def get_by_id(self, incident_id: uuid.UUID) -> Optional[Incident]:
        orm_incident = self.session.query(IncidentORM).filter(IncidentORM.incident_id == str(incident_id)).first()
        if not orm_incident:
            return None
        return self._to_domain(orm_incident)

    def get_all(self) -> List[Incident]:
        orm_incidents = self.session.query(IncidentORM).order_by(desc(IncidentORM.last_seen)).all()
        return [self._to_domain(inc) for inc in orm_incidents]

    def get_incident_events(self, incident_id: uuid.UUID) -> List[NormalizedEvent]:
        """Fetch all constituent events for an incident in stage order."""
        event_repo = EventRepository(self.session)
        rows = self.session.execute(
            incident_events_association.select()
            .where(incident_events_association.c.incident_id == str(incident_id))
            .order_by(incident_events_association.c.stage_order.asc())
        ).fetchall()
        
        events = []
        for row in rows:
            ev = event_repo.get_by_id(uuid.UUID(row.event_id))
            if ev:
                events.append(ev)
        return events

    def _to_domain(self, orm_inc: IncidentORM) -> Incident:
        # Fetch related event ids from association table
        rows = self.session.execute(
            incident_events_association.select()
            .where(incident_events_association.c.incident_id == orm_inc.incident_id)
            .order_by(incident_events_association.c.stage_order.asc())
        ).fetchall()
        related_ids = [uuid.UUID(r.event_id) for r in rows]

        involved_entities = [
            InvolvedEntity(**e) for e in (orm_inc.involved_entities or [])
        ]
        ai_sum = (
            AIInvestigationSummary(**orm_inc.ai_summary)
            if orm_inc.ai_summary
            else None
        )

        return Incident(
            incident_id=uuid.UUID(orm_inc.incident_id),
            title=orm_inc.title,
            severity=SeverityLevel(orm_inc.severity),
            status=IncidentStatus(orm_inc.status),
            first_seen=orm_inc.first_seen,
            last_seen=orm_inc.last_seen,
            involved_entities=involved_entities,
            related_event_ids=related_ids,
            detection_reasons=orm_inc.detection_reasons or [],
            confidence=orm_inc.confidence,
            mitre_tactics=orm_inc.mitre_tactics or [],
            ai_summary=ai_sum,
            created_at=orm_inc.created_at,
            updated_at=orm_inc.updated_at
        )
