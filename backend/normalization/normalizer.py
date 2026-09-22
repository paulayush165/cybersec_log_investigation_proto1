"""Event Normalization Service converting raw token dicts to NormalizedEvent models."""
import uuid
import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from backend.models.events import (
    NormalizedEvent,
    SeverityLevel,
    SourceType,
    EventType,
    EventAction
)
from backend.normalization.sanitizers import resolve_syslog_timestamp, sanitize_string

logger = logging.getLogger(__name__)


class EventNormalizer:
    """Normalizes parser token dictionaries into typed Common Event Model (CEM) instances."""

    def normalize_token_dict(self, token_dict: Dict[str, Any]) -> Optional[NormalizedEvent]:
        """Convert a single parser output dict to a NormalizedEvent."""
        if not token_dict or token_dict.get("status") == "partial_error":
            # Can optionally create a degraded generic event or skip
            raw_log = token_dict.get("raw_log", "") if token_dict else ""
            if not raw_log:
                return None
            return NormalizedEvent(
                event_id=uuid.uuid4(),
                timestamp=datetime.now(timezone.utc),
                source_type=SourceType.GENERIC,
                event_type=EventType.SYSTEM_ACTIVITY,
                severity=SeverityLevel.LOW,
                action=EventAction.OTHER,
                message="Partially parsed or malformed log entry",
                raw_log=sanitize_string(raw_log),
                parser_metadata={"parsing_error": token_dict.get("error", "Unknown error")}
            )

        try:
            # Parse and resolve timestamp
            raw_time = token_dict.get("raw_timestamp")
            if isinstance(raw_time, datetime):
                event_time = raw_time if raw_time.tzinfo else raw_time.replace(tzinfo=timezone.utc)
            elif isinstance(raw_time, str):
                event_time = resolve_syslog_timestamp(raw_time)
            else:
                event_time = datetime.now(timezone.utc)

            # Map source_type
            source_type_val = token_dict.get("source_type", "generic")
            try:
                source_type = SourceType(source_type_val)
            except ValueError:
                source_type = SourceType.GENERIC

            # Map event_type
            event_type_val = token_dict.get("event_type", "system_activity")
            try:
                event_type = EventType(event_type_val)
            except ValueError:
                event_type = EventType.SYSTEM_ACTIVITY

            # Map severity
            severity_val = str(token_dict.get("severity", "INFO")).upper()
            try:
                severity = SeverityLevel(severity_val)
            except ValueError:
                severity = SeverityLevel.INFO

            # Map action
            action_val = str(token_dict.get("action", "OTHER")).upper()
            try:
                action = EventAction(action_val)
            except ValueError:
                action = EventAction.OTHER

            return NormalizedEvent(
                event_id=token_dict.get("event_id") or uuid.uuid4(),
                timestamp=event_time,
                source_type=source_type,
                event_type=event_type,
                severity=severity,
                username=token_dict.get("username"),
                source_ip=token_dict.get("source_ip"),
                destination_ip=token_dict.get("destination_ip"),
                source_port=token_dict.get("source_port"),
                destination_port=token_dict.get("destination_port"),
                protocol=token_dict.get("protocol"),
                action=action,
                message=token_dict.get("message", "No message"),
                raw_log=token_dict.get("raw_log", ""),
                parser_metadata=token_dict.get("parser_metadata", {})
            )
        except Exception as e:
            logger.error(f"Error normalizing token dict: {e}")
            return None

    def normalize_batch(self, token_dicts: List[Dict[str, Any]]) -> List[NormalizedEvent]:
        """Normalize a list of token dictionaries."""
        events = []
        for td in token_dicts:
            ev = self.normalize_token_dict(td)
            if ev:
                events.append(ev)
        return events
