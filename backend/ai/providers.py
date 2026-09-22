"""AI LLM Providers: Decoupled adapters for Offline Mock, Gemini, and OpenAI."""
import json
import logging
import re
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional

from backend.config import settings

logger = logging.getLogger(__name__)


class BaseLLMProvider(ABC):
    """Abstract interface for all AI LLM investigation providers."""

    @abstractmethod
    def generate(self, prompt: str, system_instruction: Optional[str] = None) -> str:
        """Generate response text given a prompt and optional system instructions."""
        pass


class MockOfflineProvider(BaseLLMProvider):
    """
    Deterministic Offline AI Provider for 100% reliable offline university viva/defense.
    Extracts evidence from prompt and constructs verifiable, citation-backed JSON summaries.
    """

    def generate(self, prompt: str, system_instruction: Optional[str] = None) -> str:
        # Extract event IDs present in the prompt
        event_id_matches = re.findall(r"Event ID:\s*([0-9a-fA-F-]{36})", prompt)
        event_ids = list(dict.fromkeys(event_id_matches))  # deduplicate preserving order

        # Extract IPs and Users from prompt
        ips = list(dict.fromkeys(re.findall(r"Source IP:\s*([0-9\.]+)", prompt)))
        users = list(dict.fromkeys(re.findall(r"User:\s*([a-zA-Z0-9_\-]+)", prompt)))
        rules = list(dict.fromkeys(re.findall(r"(DET-\d{3})", prompt)))

        primary_ip = ips[0] if ips else "Unknown IP"
        primary_user = users[0] if users else "Unknown User"

        # Construct deterministic, citation-backed structured JSON response
        evidence_items = []
        for idx, eid in enumerate(event_ids[:4]):
            evidence_items.append({
                "claim": f"Observed suspicious authentication/activity event involving '{primary_ip}' / '{primary_user}'",
                "event_ids": [eid]
            })

        response_dict = {
            "incident_summary": f"Security analysis indicates a multi-stage authentication anomaly and host activity targeting user '{primary_user}' originating from source IP '{primary_ip}' [event_id: {event_ids[0] if event_ids else 'N/A'}].",
            "observed_evidence": evidence_items,
            "inferred_hypotheses": [
                {
                    "inference": f"Attacker likely executed automated brute force or credential access against '{primary_user}' before escalating access.",
                    "basis": f"Rapid chronological sequence of events citing rules {', '.join(rules or ['DET-001'])}."
                }
            ],
            "mitre_mapping": [
                "T1110.001 - Password Guessing",
                "T1548 - Abuse Elevation Control Mechanism",
                "T1136 - Create Account"
            ],
            "affected_entities": list(set(ips + users)),
            "unanswered_questions": [
                f"Is IP address {primary_ip} an authorized remote access endpoint or VPN gateway?",
                f"Did user '{primary_user}' authorize any subsequent privilege escalation commands?"
            ],
            "recommended_next_steps": [
                f"Temporarily block or quarantine incoming traffic from IP {primary_ip}.",
                f"Rotate credentials and verify authorized access keys for user '{primary_user}'.",
                "Audit local user accounts and authorization logs for persistence artifacts."
            ],
            "evidence_sufficiency": "SUFFICIENT",
            "insufficient_evidence_reason": None
        }

        return json.dumps(response_dict, indent=2)


class GeminiProvider(BaseLLMProvider):
    """Google Gemini AI Provider."""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or settings.GEMINI_API_KEY

    def generate(self, prompt: str, system_instruction: Optional[str] = None) -> str:
        if not self.api_key:
            logger.warning("Gemini API key missing; falling back to MockOfflineProvider.")
            return MockOfflineProvider().generate(prompt, system_instruction)

        try:
            from google import genai
            client = genai.Client(api_key=self.api_key)
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
                config={"system_instruction": system_instruction} if system_instruction else None
            )
            return response.text
        except Exception as e:
            logger.error(f"Gemini generation error: {e}. Falling back to MockOfflineProvider.")
            return MockOfflineProvider().generate(prompt, system_instruction)


class OpenAIProvider(BaseLLMProvider):
    """OpenAI GPT AI Provider."""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or settings.OPENAI_API_KEY

    def generate(self, prompt: str, system_instruction: Optional[str] = None) -> str:
        if not self.api_key:
            logger.warning("OpenAI API key missing; falling back to MockOfflineProvider.")
            return MockOfflineProvider().generate(prompt, system_instruction)

        try:
            from openai import OpenAI
            client = OpenAI(api_key=self.api_key)
            messages = []
            if system_instruction:
                messages.append({"role": "system", "content": system_instruction})
            messages.append({"role": "user", "content": prompt})

            response = client.chat.completions.create(
                model="gpt-4o-mini",
                messages=messages,
                response_format={"type": "json_object"}
            )
            return response.choices[0].message.content or "{}"
        except Exception as e:
            logger.error(f"OpenAI generation error: {e}. Falling back to MockOfflineProvider.")
            return MockOfflineProvider().generate(prompt, system_instruction)


def get_llm_provider(provider_type: Optional[str] = None) -> BaseLLMProvider:
    """Factory function returning the configured LLM Provider."""
    ptype = (provider_type or settings.AI_PROVIDER).lower()
    if ptype == "gemini":
        return GeminiProvider()
    elif ptype == "openai":
        return OpenAIProvider()
    else:
        return MockOfflineProvider()
