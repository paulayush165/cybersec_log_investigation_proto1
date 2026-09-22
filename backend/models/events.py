"""Common Event Model (CEM) Pydantic schemas."""
from datetime import datetime, timezone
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
    """Normalized Common Event Model representation."""
    
    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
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
