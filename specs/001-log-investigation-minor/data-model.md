# Data Models & Schemas: AI Cybersecurity Log Investigation Platform

## 1. Common Event Model (CEM)

The Common Event Model is the central normalized data contract. Every parser converts heterogeneous raw records into this schema.

### Pydantic Schema (`backend/models/events.py`)

```python
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Optional
from uuid import UUID, uuid4
from pydantic import BaseModel, Field

class SeverityLevel(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class SourceType(str, Enum):
    LINUX_AUTH = "linux_auth"
    APACHE_WEB = "apache_web"
    FIREWALL_NETWORK = "firewall_network"
    WINDOWS_SECURITY = "windows_security"
    GENERIC = "generic"

class EventType(str, Enum):
    AUTHENTICATION = "authentication"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    WEB_REQUEST = "web_request"
    NETWORK_FLOW = "network_flow"
    ACCOUNT_MANAGEMENT = "account_management"
    SYSTEM_ACTIVITY = "system_activity"

class EventAction(str, Enum):
    ACCEPTED = "ACCEPTED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    ALLOWED = "ALLOWED"
    COMMAND = "COMMAND"
    CREATED = "CREATED"
    DELETED = "DELETED"
    OTHER = "OTHER"

class NormalizedEvent(BaseModel):
    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime
    source_type: SourceType
    event_type: EventType
    severity: SeverityLevel = SeverityLevel.INFO
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    action: EventAction = EventAction.OTHER
    message: str
    raw_log: str
    parser_metadata: Dict[str, Any] = Field(default_factory=dict)
```

---

## 2. Detection & Alert Model (`backend/models/detections.py`)

```python
from datetime import datetime
from typing import List, Optional
from uuid import UUID, uuid4
from pydantic import BaseModel, Field
from backend.models.events import SeverityLevel

class DetectionAlert(BaseModel):
    detection_id: UUID = Field(default_factory=uuid4)
    rule_id: str  # e.g., 'DET-001', 'ML-ANOMALY'
    rule_name: str
    severity: SeverityLevel
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    description: str
    trigger_event_ids: List[UUID]
    explanation: str  # Explainable feature contribution or rule match reason
    detected_at: datetime = Field(default_factory=datetime.utcnow)
```

---

## 3. Incident Model (`backend/models/incidents.py`)

```python
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4
from pydantic import BaseModel, Field
from backend.models.events import SeverityLevel

class IncidentStatus(str, Enum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"

class InvolvedEntity(BaseModel):
    entity_type: str  # 'ip', 'user', 'host', 'port'
    entity_value: str
    role: str  # 'attacker', 'target', 'actor'

class AIInvestigationSummary(BaseModel):
    incident_summary: str
    observed_evidence: List[Dict[str, Any]]
    inferred_hypotheses: List[Dict[str, Any]]
    mitre_mapping: List[str]
    affected_entities: List[str]
    unanswered_questions: List[str]
    recommended_next_steps: List[str]
    evidence_sufficiency: str  # 'SUFFICIENT' | 'PARTIAL' | 'INSUFFICIENT'
    insufficient_evidence_reason: Optional[str] = None

class Incident(BaseModel):
    incident_id: UUID = Field(default_factory=uuid4)
    title: str
    severity: SeverityLevel
    status: IncidentStatus = IncidentStatus.OPEN
    first_seen: datetime
    last_seen: datetime
    involved_entities: List[InvolvedEntity] = Field(default_factory=list)
    related_event_ids: List[UUID] = Field(default_factory=list)
    detection_reasons: List[str] = Field(default_factory=list)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    mitre_tactics: List[str] = Field(default_factory=list)
    ai_summary: Optional[AIInvestigationSummary] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
```

---

## 4. PostgreSQL Relational ORM Mapping (`backend/database/models.py`)

```python
from sqlalchemy import Column, String, DateTime, Integer, Float, Text, ForeignKey, Table
from sqlalchemy.dialects.postgresql import UUID, JSONB, ARRAY
from sqlalchemy.orm import declarative_base, relationship
import uuid

Base = declarative_base()

incident_events_association = Table(
    'incident_events',
    Base.metadata,
    Column('incident_id', UUID(as_uuid=True), ForeignKey('incidents.incident_id', ondelete='CASCADE'), primary_key=True),
    Column('event_id', UUID(as_uuid=True), ForeignKey('events.event_id', ondelete='CASCADE'), primary_key=True),
    Column('stage_order', Integer, default=0)
)

class EventORM(Base):
    __tablename__ = 'events'

    event_id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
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
    parser_metadata = Column(JSONB, default=dict)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow)

class DetectionORM(Base):
    __tablename__ = 'detections'

    detection_id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    rule_id = Column(String(64), nullable=False)
    rule_name = Column(String(255), nullable=False)
    severity = Column(String(32), nullable=False)
    mitre_tactic = Column(String(128), nullable=True)
    mitre_technique = Column(String(128), nullable=True)
    description = Column(Text, nullable=False)
    trigger_event_ids = Column(ARRAY(UUID(as_uuid=True)), nullable=False)
    explanation = Column(Text, nullable=False)
    detected_at = Column(DateTime(timezone=True), default=datetime.utcnow)

class IncidentORM(Base):
    __tablename__ = 'incidents'

    incident_id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String(255), nullable=False)
    severity = Column(String(32), nullable=False)
    status = Column(String(32), default='OPEN')
    first_seen = Column(DateTime(timezone=True), nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=False)
    involved_entities = Column(JSONB, default=list)
    detection_reasons = Column(ARRAY(String), default=list)
    confidence = Column(Float, default=0.8)
    mitre_tactics = Column(ARRAY(String), default=list)
    ai_summary = Column(JSONB, nullable=True)
    created_at = Column(DateTime(timezone=True), default=datetime.utcnow)
    updated_at = Column(DateTime(timezone=True), default=datetime.utcnow)

    events = relationship('EventORM', secondary=incident_events_association, backref='incidents')
```
