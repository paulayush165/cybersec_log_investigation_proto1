"""Detection Alert models."""
from datetime import datetime, timezone
from typing import List, Optional
from uuid import UUID, uuid4
from pydantic import BaseModel, Field
from backend.models.events import SeverityLevel


class DetectionAlert(BaseModel):
    """Represents a suspicious activity alert triggered by a rule or ML detector."""
    
    detection_id: UUID = Field(default_factory=uuid4)
    rule_id: str  # e.g., 'DET-001', 'DET-002', 'ML-ANOMALY'
    rule_name: str
    severity: SeverityLevel
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    description: str
    trigger_event_ids: List[UUID] = Field(default_factory=list)
    explanation: str
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
