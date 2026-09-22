"""Forensic Evidence Extraction and Pivotal Window Sampling."""
from typing import List, Set
import uuid

from backend.models.events import NormalizedEvent, SeverityLevel
from backend.models.incidents import Incident


class EvidenceService:
    """Extracts and samples forensic evidence for investigation and AI reasoning."""

    @staticmethod
    def get_pivotal_evidence(
        incident: Incident,
        events: List[NormalizedEvent],
        max_events: int = 30
    ) -> List[NormalizedEvent]:
        """
        Extract a prioritized evidence window:
        1. All alert trigger events
        2. First 5 events (initial access / baseline)
        3. Last 5 events (impact / latest activity)
        4. Highest severity events
        Returns chronologically sorted list of unique events capped at max_events.
        """
        if not events:
            return []

        if len(events) <= max_events:
            return sorted(events, key=lambda e: e.timestamp)

        event_map = {e.event_id: e for e in events}
        selected_ids: Set[uuid.UUID] = set()

        # 1. Add all related event IDs in incident
        for eid in incident.related_event_ids:
            if eid in event_map:
                selected_ids.add(eid)

        events_sorted = sorted(events, key=lambda e: e.timestamp)

        # 2. Add first 5 events
        for e in events_sorted[:5]:
            selected_ids.add(e.event_id)

        # 3. Add last 5 events
        for e in events_sorted[-5:]:
            selected_ids.add(e.event_id)

        # 4. Add high severity events if room remains
        severity_priority = [SeverityLevel.CRITICAL, SeverityLevel.HIGH, SeverityLevel.MEDIUM]
        for sev in severity_priority:
            if len(selected_ids) >= max_events:
                break
            for e in events_sorted:
                if e.severity == sev:
                    selected_ids.add(e.event_id)
                if len(selected_ids) >= max_events:
                    break

        # 5. Fill remaining slots with chronological events if still under capacity
        if len(selected_ids) < max_events:
            for e in events_sorted:
                selected_ids.add(e.event_id)
                if len(selected_ids) >= max_events:
                    break

        selected_events = [event_map[eid] for eid in selected_ids if eid in event_map]
        selected_events.sort(key=lambda e: e.timestamp)
        return selected_events[:max_events]
