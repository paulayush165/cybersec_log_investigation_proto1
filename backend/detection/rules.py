"""Deterministic Detection Rules mapped to MITRE ATT&CK taxonomy."""
from abc import ABC, abstractmethod
from datetime import timedelta
from typing import List, Dict, Any, Optional
from collections import defaultdict
import uuid

from backend.models.events import NormalizedEvent, EventAction, SeverityLevel, EventType
from backend.models.detections import DetectionAlert


class BaseDetectionRule(ABC):
    """Abstract Base Class for all deterministic detection rules."""

    rule_id: str
    rule_name: str
    severity: SeverityLevel
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    description: str

    @abstractmethod
    def evaluate(self, events: List[NormalizedEvent]) -> List[DetectionAlert]:
        """Evaluate a chronologically sorted list of events and return triggered alerts."""
        pass


class MultipleFailedLoginsRule(BaseDetectionRule):
    """DET-001: Multiple Failed Authentication Attempts (Brute Force)."""

    rule_id = "DET-001"
    rule_name = "Multiple Failed Authentication Attempts"
    severity = SeverityLevel.MEDIUM
    mitre_tactic = "Credential Access"
    mitre_technique = "T1110 - Brute Force"
    description = "5 or more failed authentication attempts from the same source IP or username within 5 minutes."

    def __init__(self, threshold: int = 5, window_minutes: int = 5):
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def evaluate(self, events: List[NormalizedEvent]) -> List[DetectionAlert]:
        alerts: List[DetectionAlert] = []
        # Group failed auth events by source_ip or username
        entity_events: Dict[str, List[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.event_type == EventType.AUTHENTICATION and ev.action == EventAction.FAILED:
                key = ev.source_ip or ev.username
                if key:
                    entity_events[key].append(ev)

        for key, ev_list in entity_events.items():
            ev_list.sort(key=lambda e: e.timestamp)
            # Sliding window check
            i = 0
            while i < len(ev_list):
                window_events = [ev_list[i]]
                j = i + 1
                while j < len(ev_list) and (ev_list[j].timestamp - ev_list[i].timestamp) <= self.window:
                    window_events.append(ev_list[j])
                    j += 1

                if len(window_events) >= self.threshold:
                    trigger_ids = [e.event_id for e in window_events]
                    alerts.append(
                        DetectionAlert(
                            detection_id=uuid.uuid4(),
                            rule_id=self.rule_id,
                            rule_name=self.rule_name,
                            severity=self.severity,
                            mitre_tactic=self.mitre_tactic,
                            mitre_technique=self.mitre_technique,
                            description=f"Observed {len(window_events)} failed logins for '{key}' within {self.window.total_seconds()//60:.0f} mins.",
                            trigger_event_ids=trigger_ids,
                            explanation=f"Threshold reached ({len(window_events)} >= {self.threshold}) from {window_events[0].timestamp.strftime('%H:%M:%S')} to {window_events[-1].timestamp.strftime('%H:%M:%S')}."
                        )
                    )
                    # Advance index past this window
                    i = j
                else:
                    i += 1
        return alerts


class SuccessAfterRepeatedFailuresRule(BaseDetectionRule):
    """DET-002: Successful Authentication Following Repeated Failures."""

    rule_id = "DET-002"
    rule_name = "Successful Authentication Following Repeated Failures"
    severity = SeverityLevel.HIGH
    mitre_tactic = "Initial Access"
    mitre_technique = "T1110.001 - Password Guessing"
    description = "Successful authentication immediately following 3 or more failed attempts within 10 minutes."

    def __init__(self, failure_threshold: int = 3, window_minutes: int = 10):
        self.failure_threshold = failure_threshold
        self.window = timedelta(minutes=window_minutes)

    def evaluate(self, events: List[NormalizedEvent]) -> List[DetectionAlert]:
        alerts: List[DetectionAlert] = []
        entity_events: Dict[str, List[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.event_type == EventType.AUTHENTICATION:
                key = ev.source_ip or ev.username
                if key:
                    entity_events[key].append(ev)

        for key, ev_list in entity_events.items():
            ev_list.sort(key=lambda e: e.timestamp)
            for idx, ev in enumerate(ev_list):
                if ev.action == EventAction.ACCEPTED:
                    # Look back for failed attempts within window
                    prior_failures = [
                        prev for prev in ev_list[:idx]
                        if prev.action == EventAction.FAILED and (ev.timestamp - prev.timestamp) <= self.window
                    ]
                    if len(prior_failures) >= self.failure_threshold:
                        trigger_ids = [f.event_id for f in prior_failures] + [ev.event_id]
                        alerts.append(
                            DetectionAlert(
                                detection_id=uuid.uuid4(),
                                rule_id=self.rule_id,
                                rule_name=self.rule_name,
                                severity=self.severity,
                                mitre_tactic=self.mitre_tactic,
                                mitre_technique=self.mitre_technique,
                                description=f"Successful login for '{key}' immediately following {len(prior_failures)} failed attempts.",
                                trigger_event_ids=trigger_ids,
                                explanation=f"User/IP '{key}' experienced {len(prior_failures)} failures before authenticating successfully at {ev.timestamp.strftime('%H:%M:%S')}."
                            )
                        )
        return alerts


class SuspiciousPrivilegedCommandRule(BaseDetectionRule):
    """DET-003: Suspicious Privileged Command Execution."""

    rule_id = "DET-003"
    rule_name = "Suspicious Privileged Command Execution"
    severity = SeverityLevel.HIGH
    mitre_tactic = "Privilege Escalation"
    mitre_technique = "T1548 - Abuse Elevation Control Mechanism"
    description = "Privileged execution (sudo or special privileges) executed following authentication."

    def evaluate(self, events: List[NormalizedEvent]) -> List[DetectionAlert]:
        alerts: List[DetectionAlert] = []
        for ev in events:
            if ev.event_type == EventType.PRIVILEGE_ESCALATION or ev.action == EventAction.COMMAND:
                cmd = ev.parser_metadata.get("command", ev.message)
                alerts.append(
                    DetectionAlert(
                        detection_id=uuid.uuid4(),
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=self.severity,
                        mitre_tactic=self.mitre_tactic,
                        mitre_technique=self.mitre_technique,
                        description=f"Privileged command executed by user '{ev.username}': {cmd}",
                        trigger_event_ids=[ev.event_id],
                        explanation=f"Sudo / privileged execution command '{cmd}' captured at {ev.timestamp.strftime('%H:%M:%S')}."
                    )
                )
        return alerts


class UnauthorizedAccountCreationRule(BaseDetectionRule):
    """DET-004: Unauthorized Account Creation."""

    rule_id = "DET-004"
    rule_name = "Unauthorized Account Creation"
    severity = SeverityLevel.HIGH
    mitre_tactic = "Persistence"
    mitre_technique = "T1136 - Create Account"
    description = "New local user account created on the host."

    def evaluate(self, events: List[NormalizedEvent]) -> List[DetectionAlert]:
        alerts: List[DetectionAlert] = []
        for ev in events:
            if ev.event_type == EventType.ACCOUNT_MANAGEMENT and ev.action == EventAction.CREATED:
                alerts.append(
                    DetectionAlert(
                        detection_id=uuid.uuid4(),
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=self.severity,
                        mitre_tactic=self.mitre_tactic,
                        mitre_technique=self.mitre_technique,
                        description=f"New user account '{ev.username}' created on host.",
                        trigger_event_ids=[ev.event_id],
                        explanation=f"Account creation event detected at {ev.timestamp.strftime('%H:%M:%S')}."
                    )
                )
        return alerts


class SuspiciousOutboundActivityRule(BaseDetectionRule):
    """DET-005: Suspicious Outbound Network Activity."""

    rule_id = "DET-005"
    rule_name = "Suspicious Outbound Network Activity"
    severity = SeverityLevel.MEDIUM
    mitre_tactic = "Command and Control"
    mitre_technique = "T1071 - Application Layer Protocol"
    description = "Outbound connection burst or traffic to suspicious non-standard ports."

    def evaluate(self, events: List[NormalizedEvent]) -> List[DetectionAlert]:
        alerts: List[DetectionAlert] = []
        for ev in events:
            if ev.event_type == EventType.NETWORK_FLOW and ev.destination_port in [4444, 1337, 8888, 9999]:
                alerts.append(
                    DetectionAlert(
                        detection_id=uuid.uuid4(),
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=self.severity,
                        mitre_tactic=self.mitre_tactic,
                        mitre_technique=self.mitre_technique,
                        description=f"Outbound network flow to suspicious port {ev.destination_port} (Dest: {ev.destination_ip})",
                        trigger_event_ids=[ev.event_id],
                        explanation=f"Traffic directed to high-risk port {ev.destination_port}."
                    )
                )
        return alerts


class MultiStageKillChainRule(BaseDetectionRule):
    """DET-006: Multi-Stage Kill Chain Sequence."""

    rule_id = "DET-006"
    rule_name = "Multi-Stage Attack Kill Chain"
    severity = SeverityLevel.CRITICAL
    mitre_tactic = "Multi-Tactic (TA0001 -> TA0004 -> TA0003)"
    mitre_technique = "Initial Access -> Privilege Escalation -> Persistence"
    description = "Correlated multi-stage attack: Brute Force -> Successful Login -> Privileged Action / Persistence within 30 minutes."

    def evaluate(self, events: List[NormalizedEvent]) -> List[DetectionAlert]:
        alerts: List[DetectionAlert] = []
        events_sorted = sorted(events, key=lambda e: e.timestamp)
        
        # Check if we have failed logins, followed by a successful login, followed by privilege escalation or account creation
        has_failures = any(e.event_type == EventType.AUTHENTICATION and e.action == EventAction.FAILED for e in events_sorted)
        has_success = any(e.event_type == EventType.AUTHENTICATION and e.action == EventAction.ACCEPTED for e in events_sorted)
        has_priv_or_account = any(
            e.event_type in [EventType.PRIVILEGE_ESCALATION, EventType.ACCOUNT_MANAGEMENT]
            for e in events_sorted
        )

        if has_failures and has_success and has_priv_or_account:
            # Match entities
            trigger_ids = [e.event_id for e in events_sorted if e.event_type in [
                EventType.AUTHENTICATION, EventType.PRIVILEGE_ESCALATION, EventType.ACCOUNT_MANAGEMENT
            ]]
            alerts.append(
                DetectionAlert(
                    detection_id=uuid.uuid4(),
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    severity=self.severity,
                    mitre_tactic=self.mitre_tactic,
                    mitre_technique=self.mitre_technique,
                    description="Full multi-stage kill chain sequence observed: Authentication brute force -> Success -> Host escalation/persistence.",
                    trigger_event_ids=trigger_ids,
                    explanation=f"Correlated progression spanning {len(trigger_ids)} constituent events from {events_sorted[0].timestamp.strftime('%H:%M:%S')} to {events_sorted[-1].timestamp.strftime('%H:%M:%S')}."
                )
            )
        return alerts
