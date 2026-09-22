"""Unit tests for Detection Rules."""
from datetime import datetime, timezone, timedelta
import uuid

from backend.models.events import NormalizedEvent, SourceType, EventType, SeverityLevel, EventAction
from backend.detection.rules import MultipleFailedLoginsRule, SuccessAfterRepeatedFailuresRule, MultiStageKillChainRule
from backend.detection.engine import DetectionEngine


def test_multiple_failed_logins_rule():
    rule = MultipleFailedLoginsRule(threshold=5, window_minutes=5)
    base_time = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
    
    # 5 failed events within 2 minutes
    events = [
        NormalizedEvent(
            event_id=uuid.uuid4(),
            timestamp=base_time + timedelta(seconds=i*20),
            source_type=SourceType.LINUX_AUTH,
            event_type=EventType.AUTHENTICATION,
            severity=SeverityLevel.HIGH,
            username="admin",
            source_ip="192.168.1.100",
            action=EventAction.FAILED,
            message="Failed login",
            raw_log="raw log"
        )
        for i in range(5)
    ]
    
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "DET-001"
    assert len(alerts[0].trigger_event_ids) == 5


def test_success_after_repeated_failures_rule():
    rule = SuccessAfterRepeatedFailuresRule(failure_threshold=3, window_minutes=10)
    base_time = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
    
    # 3 failures + 1 success
    events = [
        NormalizedEvent(
            event_id=uuid.uuid4(),
            timestamp=base_time + timedelta(seconds=i*30),
            source_type=SourceType.LINUX_AUTH,
            event_type=EventType.AUTHENTICATION,
            severity=SeverityLevel.HIGH,
            username="admin",
            source_ip="192.168.1.100",
            action=EventAction.FAILED,
            message="Failed login",
            raw_log="raw log"
        )
        for i in range(3)
    ]
    # Add success
    events.append(
        NormalizedEvent(
            event_id=uuid.uuid4(),
            timestamp=base_time + timedelta(seconds=120),
            source_type=SourceType.LINUX_AUTH,
            event_type=EventType.AUTHENTICATION,
            severity=SeverityLevel.INFO,
            username="admin",
            source_ip="192.168.1.100",
            action=EventAction.ACCEPTED,
            message="Accepted password",
            raw_log="raw log"
        )
    )
    
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "DET-002"
    assert alerts[0].severity == SeverityLevel.HIGH


def test_multi_stage_kill_chain_rule():
    engine = DetectionEngine()
    base_time = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
    
    events = [
        # Failures
        NormalizedEvent(
            event_id=uuid.uuid4(),
            timestamp=base_time,
            source_type=SourceType.LINUX_AUTH,
            event_type=EventType.AUTHENTICATION,
            action=EventAction.FAILED,
            username="admin",
            source_ip="10.0.0.1",
            message="Failed password",
            raw_log="raw"
        ),
        # Success
        NormalizedEvent(
            event_id=uuid.uuid4(),
            timestamp=base_time + timedelta(minutes=2),
            source_type=SourceType.LINUX_AUTH,
            event_type=EventType.AUTHENTICATION,
            action=EventAction.ACCEPTED,
            username="admin",
            source_ip="10.0.0.1",
            message="Accepted password",
            raw_log="raw"
        ),
        # Privileged command
        NormalizedEvent(
            event_id=uuid.uuid4(),
            timestamp=base_time + timedelta(minutes=4),
            source_type=SourceType.LINUX_AUTH,
            event_type=EventType.PRIVILEGE_ESCALATION,
            action=EventAction.COMMAND,
            username="admin",
            source_ip="10.0.0.1",
            message="sudo command",
            raw_log="raw",
            parser_metadata={"command": "/bin/bash"}
        )
    ]
    
    alerts = engine.evaluate(events)
    rule_ids = [a.rule_id for a in alerts]
    assert "DET-003" in rule_ids
    assert "DET-006" in rule_ids
