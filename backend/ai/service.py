"""AI Investigation Service orchestrating LLM analysis and evidence grounding."""
import json
import logging
import re
from typing import List, Optional, Tuple, Dict, Any
from sqlalchemy.orm import Session

from backend.models.events import NormalizedEvent
from backend.models.incidents import Incident, AIInvestigationSummary
from backend.ai.providers import BaseLLMProvider, get_llm_provider
from backend.ai.prompts import (
    SYSTEM_INVESTIGATION_INSTRUCTION,
    build_investigation_prompt,
    build_qa_prompt
)
from backend.ai.validator import GroundingValidator
from backend.incidents.evidence import EvidenceService
from backend.database.repositories import IncidentRepository

logger = logging.getLogger(__name__)


class AIInvestigationService:
    """Orchestrator for grounded AI incident investigation and conversational Q&A."""

    def __init__(self, session: Optional[Session] = None, provider: Optional[BaseLLMProvider] = None):
        self.session = session
        self.provider = provider or get_llm_provider()
        self.incident_repo = IncidentRepository(session) if session else None

    def investigate_incident(
        self,
        incident: Incident,
        events: List[NormalizedEvent],
        save_to_db: bool = True
    ) -> Tuple[AIInvestigationSummary, Dict[str, Any]]:
        """
        Generate a structured, evidence-grounded investigation summary for an incident.
        """
        # 1. Sample pivotal evidence window (max 30 events)
        pivotal_events = EvidenceService.get_pivotal_evidence(incident, events, max_events=30)
        valid_event_ids = {e.event_id for e in events}

        # 2. Build structured prompt
        prompt = build_investigation_prompt(incident, pivotal_events)

        # 3. Call LLM provider
        raw_response = self.provider.generate(prompt, system_instruction=SYSTEM_INVESTIGATION_INSTRUCTION)

        # 4. Parse JSON response
        try:
            # Strip possible markdown code fences (```json ... ```)
            cleaned_json = re.sub(r"^```(?:json)?\s*", "", raw_response.strip(), flags=re.MULTILINE)
            cleaned_json = re.sub(r"\s*```$", "", cleaned_json.strip(), flags=re.MULTILINE)
            data = json.loads(cleaned_json)
            summary_obj = AIInvestigationSummary(**data)
        except Exception as e:
            logger.error(f"Error parsing LLM response as JSON: {e}. Raw response: {raw_response[:200]}")
            # Fallback to minimal structured summary
            summary_obj = AIInvestigationSummary(
                incident_summary=f"Automated incident analysis for {incident.title}.",
                observed_evidence=[{"claim": f"Observed {len(pivotal_events)} events across time window.", "event_ids": [str(e.event_id) for e in pivotal_events[:3]]}],
                inferred_hypotheses=[{"inference": "Potential security breach requiring analyst investigation.", "basis": "Correlated detection alerts."}],
                mitre_mapping=incident.mitre_tactics or ["T1110 - Brute Force"],
                affected_entities=[e.entity_value for e in incident.involved_entities],
                unanswered_questions=["Is the attacking source IP internal or external?"],
                recommended_next_steps=["Quarantine source IP address", "Review authentication logs"],
                evidence_sufficiency="PARTIAL",
                insufficient_evidence_reason="Raw LLM output required fallback formatting."
            )

        # 5. Zero-hallucination verification
        validated_summary, audit_report = GroundingValidator.verify_and_filter_summary(
            summary_obj, valid_event_ids
        )

        # 6. Save to incident record in DB
        if save_to_db and self.incident_repo:
            incident.ai_summary = validated_summary
            self.incident_repo.save(incident)

        return validated_summary, audit_report

    def answer_question(
        self,
        incident: Incident,
        events: List[NormalizedEvent],
        question: str
    ) -> str:
        """Answer an analyst natural language question grounded in the incident's evidence."""
        pivotal_events = EvidenceService.get_pivotal_evidence(incident, events, max_events=30)
        prompt = build_qa_prompt(incident, pivotal_events, question)
        return self.provider.generate(prompt)
