"""Incident and AI Investigation models."""
from datetime import datetime, timezone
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
    role: str = "actor"  # 'attacker', 'target', 'actor'


class AIInvestigationSummary(BaseModel):
    """Structured, evidence-grounded AI investigation response."""
    
    incident_summary: str
    observed_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    inferred_hypotheses: List[Dict[str, Any]] = Field(default_factory=list)
    mitre_mapping: List[str] = Field(default_factory=list)
    affected_entities: List[str] = Field(default_factory=list)
    unanswered_questions: List[str] = Field(default_factory=list)
    recommended_next_steps: List[str] = Field(default_factory=list)
    evidence_sufficiency: str = "SUFFICIENT"  # 'SUFFICIENT' | 'PARTIAL' | 'INSUFFICIENT'
    insufficient_evidence_reason: Optional[str] = None


class Incident(BaseModel):
    """Represents an aggregated cybersecurity incident."""
    
    incident_id: UUID = Field(default_factory=uuid4)
    title: str
    severity: SeverityLevel
    status: IncidentStatus = IncidentStatus.OPEN
    first_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    involved_entities: List[InvolvedEntity] = Field(default_factory=list)
    related_event_ids: List[UUID] = Field(default_factory=list)
    detection_reasons: List[str] = Field(default_factory=list)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    mitre_tactics: List[str] = Field(default_factory=list)
    ai_summary: Optional[AIInvestigationSummary] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
