"""Correlation Engine clustering alerts and events into unified Incidents."""
from datetime import timedelta
from typing import List, Dict, Set, Any
import uuid
import logging
from collections import defaultdict

from backend.models.events import NormalizedEvent, SeverityLevel
from backend.models.detections import DetectionAlert
from backend.models.incidents import Incident, IncidentStatus, InvolvedEntity

logger = logging.getLogger(__name__)


class CorrelationEngine:
    """Correlates security alerts and normalized events across temporal windows and entities."""

    def __init__(self, window_minutes: int = 15):
        self.window = timedelta(minutes=window_minutes)

    def correlate(
        self,
        events: List[NormalizedEvent],
        alerts: List[DetectionAlert]
    ) -> List[Incident]:
        """Group alerts and related events into correlated Incidents."""
        if not alerts and not events:
            return []

        event_map: Dict[uuid.UUID, NormalizedEvent] = {e.event_id: e for e in events}
        
        # If no alerts triggered, return empty list (no suspicious incidents)
        if not alerts:
            return []

        # Initialize single-alert clusters
        clusters: List[List[DetectionAlert]] = [[a] for a in alerts]

        # Iterative cluster merging to find connected components
        merged = True
        while merged:
            merged = False
            for i in range(len(clusters)):
                for j in range(i + 1, len(clusters)):
                    events_i = [event_map[eid] for a in clusters[i] for eid in a.trigger_event_ids if eid in event_map]
                    events_j = [event_map[eid] for a in clusters[j] for eid in a.trigger_event_ids if eid in event_map]
                    
                    entities_i = self._extract_alert_entities(events_i)
                    entities_j = self._extract_alert_entities(events_j)
                    
                    shared_entities = bool(entities_i.intersection(entities_j))
                    shared_events = bool(set(e.event_id for e in events_i).intersection(set(e.event_id for e in events_j)))
                    
                    if events_i and events_j:
                        min_ti = min(e.timestamp for e in events_i)
                        max_ti = max(e.timestamp for e in events_i)
                        min_tj = min(e.timestamp for e in events_j)
                        max_tj = max(e.timestamp for e in events_j)
                        time_overlap = (min_ti - self.window <= max_tj and min_tj - self.window <= max_ti)
                    else:
                        time_overlap = True

                    if (shared_entities or shared_events) and time_overlap:
                        # Merge cluster j into cluster i
                        clusters[i].extend(clusters[j])
                        clusters.pop(j)
                        merged = True
                        break
                if merged:
                    break

        # Build Incident for each alert cluster
        incidents: List[Incident] = []
        for cluster in clusters:
            inc = self._build_incident_from_cluster(cluster, event_map, events)
            incidents.append(inc)

        logger.info(f"Correlated {len(alerts)} alerts into {len(incidents)} Incidents.")
        return incidents

    def _extract_alert_entities(self, events: List[NormalizedEvent]) -> Set[str]:
        entities: Set[str] = set()
        for ev in events:
            if ev.source_ip:
                entities.add(f"ip:{ev.source_ip}")
            if ev.destination_ip:
                entities.add(f"ip:{ev.destination_ip}")
            if ev.username:
                entities.add(f"user:{ev.username}")
        return entities

    def _build_incident_from_cluster(
        self,
        cluster: List[DetectionAlert],
        event_map: Dict[uuid.UUID, NormalizedEvent],
        all_events: List[NormalizedEvent]
    ) -> Incident:
        trigger_ids: Set[uuid.UUID] = set()
        detection_reasons: List[str] = []
        mitre_tactics: Set[str] = set()
        severities: List[SeverityLevel] = []

        for alert in cluster:
            trigger_ids.update(alert.trigger_event_ids)
            detection_reasons.append(f"{alert.rule_id} ({alert.rule_name}): {alert.description}")
            if alert.mitre_tactic:
                mitre_tactics.add(alert.mitre_tactic)
            severities.append(alert.severity)

        # Collect all events triggered
        constituent_events = [event_map[eid] for eid in trigger_ids if eid in event_map]
        
        # Expand to include intermediate context events between first and last seen for same entities
        if constituent_events:
            first_seen = min(e.timestamp for e in constituent_events)
            last_seen = max(e.timestamp for e in constituent_events)
            involved_ips = {e.source_ip for e in constituent_events if e.source_ip}
            involved_users = {e.username for e in constituent_events if e.username}

            for ev in all_events:
                if first_seen <= ev.timestamp <= last_seen:
                    if (ev.source_ip and ev.source_ip in involved_ips) or (ev.username and ev.username in involved_users):
                        trigger_ids.add(ev.event_id)
        else:
            first_seen = cluster[0].detected_at
            last_seen = cluster[0].detected_at

        # Build involved entity list
        entities: List[InvolvedEntity] = []
        seen_entity_keys = set()
        for eid in trigger_ids:
            ev = event_map.get(eid)
            if not ev:
                continue
            if ev.source_ip and f"ip:{ev.source_ip}" not in seen_entity_keys:
                entities.append(InvolvedEntity(entity_type="ip", entity_value=ev.source_ip, role="attacker"))
                seen_entity_keys.add(f"ip:{ev.source_ip}")
            if ev.username and f"user:{ev.username}" not in seen_entity_keys:
                entities.append(InvolvedEntity(entity_type="user", entity_value=ev.username, role="target"))
                seen_entity_keys.add(f"user:{ev.username}")

        # Compute max severity
        severity_order = [SeverityLevel.INFO, SeverityLevel.LOW, SeverityLevel.MEDIUM, SeverityLevel.HIGH, SeverityLevel.CRITICAL]
        max_severity = max(severities, key=lambda s: severity_order.index(s)) if severities else SeverityLevel.MEDIUM

        # Generate descriptive title
        primary_entity = entities[0].entity_value if entities else "Host"
        rule_names = [a.rule_name for a in cluster]
        if "Multi-Stage Attack Kill Chain" in rule_names:
            title = f"Critical Multi-Stage Attack on {primary_entity}"
        elif "Multiple Failed Authentication Attempts" in rule_names:
            title = f"Potential Authentication Brute Force on {primary_entity}"
        else:
            title = f"Suspicious Activity Incident involving {primary_entity}"

        # Confidence calculation
        confidence = min(1.0, 0.75 + (len(cluster) * 0.05))

        # Sort event ids chronologically
        sorted_event_ids = sorted(
            list(trigger_ids),
            key=lambda eid: event_map[eid].timestamp if eid in event_map else first_seen
        )

        return Incident(
            incident_id=uuid.uuid4(),
            title=title,
            severity=max_severity,
            status=IncidentStatus.OPEN,
            first_seen=first_seen,
            last_seen=last_seen,
            involved_entities=entities,
            related_event_ids=sorted_event_ids,
            detection_reasons=detection_reasons,
            confidence=round(confidence, 2),
            mitre_tactics=list(mitre_tactics)
        )
