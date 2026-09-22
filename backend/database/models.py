"""SQLAlchemy ORM models for PostgreSQL and SQLite persistence."""
from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Column,
    String,
    DateTime,
    Integer,
    Float,
    Text,
    ForeignKey,
    Table,
    JSON
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()

# Many-to-Many association table linking Incidents to constituent Events
incident_events_association = Table(
    "incident_events",
    Base.metadata,
    Column("incident_id", String(36), ForeignKey("incidents.incident_id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", String(36), ForeignKey("events.event_id", ondelete="CASCADE"), primary_key=True),
    Column("stage_order", Integer, default=0)
)


class EventORM(Base):
    """ORM model representing normalized log events."""
    
    __tablename__ = "events"

    event_id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, nullable=False, index=True)
    source_type = Column(String(64), nullable=False)
    event_type = Column(String(64), nullable=False)
    severity = Column(String(32), nullable=False)
    username = Column(String(128), nullable=True, index=True)
    source_ip = Column(String(64), nullable=True, index=True)
    destination_ip = Column(String(64), nullable=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(32), nullable=True)
    action = Column(String(64), nullable=False)
    message = Column(Text, nullable=False)
    raw_log = Column(Text, nullable=False)
    parser_metadata = Column(JSON, default=dict)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class DetectionORM(Base):
    """ORM model representing detection alerts."""
    
    __tablename__ = "detections"

    detection_id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    rule_id = Column(String(64), nullable=False)
    rule_name = Column(String(255), nullable=False)
    severity = Column(String(32), nullable=False)
    mitre_tactic = Column(String(128), nullable=True)
    mitre_technique = Column(String(128), nullable=True)
    description = Column(Text, nullable=False)
    trigger_event_ids = Column(JSON, default=list)  # List of UUID strings
    explanation = Column(Text, nullable=False)
    detected_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class IncidentORM(Base):
    """ORM model representing aggregated incidents."""
    
    __tablename__ = "incidents"

    incident_id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String(255), nullable=False)
    severity = Column(String(32), nullable=False)
    status = Column(String(32), default="OPEN")
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    involved_entities = Column(JSON, default=list)
    detection_reasons = Column(JSON, default=list)
    confidence = Column(Float, default=0.8)
    mitre_tactics = Column(JSON, default=list)
    ai_summary = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    events = relationship("EventORM", secondary=incident_events_association, backref="incidents")
