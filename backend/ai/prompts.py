"""Structured Prompt Engineering Templates for Evidence-Grounded AI Investigations."""
from typing import List
from backend.models.events import NormalizedEvent
from backend.models.incidents import Incident

SYSTEM_INVESTIGATION_INSTRUCTION = """You are an expert Cybersecurity Incident Response Analyst and Forensic Investigator.
Your task is to analyze structured forensic evidence from a security incident and produce a grounded, factual, and actionable investigation report.

CRITICAL CONSTRAINTS (STRICTLY ENFORCED):
1. ZERO HALLUCINATION: You must NEVER fabricate or invent event IDs, IP addresses, usernames, timestamps, or system activities.
2. EVIDENCE CITATION: Every factual statement and observed evidence item MUST cite the exact constituent Event ID(s) provided in the <evidence> block (e.g. [event_id: <uuid>]).
3. FACT VS. INFERENCE SEPARATION: Clearly distinguish between observed factual evidence and your analytic inferences/hypotheses.
4. INSUFFICIENT EVIDENCE FALLBACK: If evidence is missing, ambiguous, or incomplete to substantiate an attack vector, you MUST explicitly state that evidence is insufficient.
5. JSON ONLY: You must respond ONLY with a valid JSON object strictly matching the requested schema.
"""

def build_investigation_prompt(incident: Incident, evidence_events: List[NormalizedEvent]) -> str:
    """Construct structured investigation prompt with XML evidence boundaries."""
    
    entities_str = ", ".join([f"{e.entity_type}:{e.entity_value} ({e.role})" for e in incident.involved_entities])
    rules_str = "\n".join([f"- {r}" for r in incident.detection_reasons])
    
    evidence_lines = []
    for idx, ev in enumerate(evidence_events, start=1):
        evidence_lines.append(
            f"Event #{idx}:\n"
            f"  Event ID: {ev.event_id}\n"
            f"  Timestamp: {ev.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
            f"  Source Type: {ev.source_type.value}\n"
            f"  Event Type: {ev.event_type.value}\n"
            f"  Severity: {ev.severity.value}\n"
            f"  Action: {ev.action.value}\n"
            f"  Source IP: {ev.source_ip or 'N/A'}\n"
            f"  User: {ev.username or 'N/A'}\n"
            f"  Destination IP/Port: {ev.destination_ip or 'N/A'}:{ev.destination_port or 'N/A'}\n"
            f"  Message: {ev.message}\n"
            f"  Raw Log: {ev.raw_log}\n"
        )
    
    evidence_block = "\n".join(evidence_lines)

    prompt = f"""INCIDENT METADATA:
- Incident Title: {incident.title}
- Severity: {incident.severity.value}
- Time Horizon: {incident.first_seen.strftime('%Y-%m-%d %H:%M:%S UTC')} to {incident.last_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}
- Involved Entities: {entities_str}
- Triggered Detection Reasons:
{rules_str}

<evidence>
{evidence_block}
</evidence>

REQUIRED OUTPUT JSON SCHEMA:
{{
  "incident_summary": "High-level summary of the incident citing [event_id: ...]",
  "observed_evidence": [
    {{"claim": "Observed fact description", "event_ids": ["uuid-1", "uuid-2"]}}
  ],
  "inferred_hypotheses": [
    {{"inference": "Hypothesized attacker objective / methodology", "basis": "Why this is inferred from the evidence"}}
  ],
  "mitre_mapping": ["T1110.001 - Password Guessing", "T1548 - Abuse Elevation Control"],
  "affected_entities": ["192.168.1.185", "admin"],
  "unanswered_questions": ["What other systems were accessed by this IP?"],
  "recommended_next_steps": ["Quarantine IP at firewall", "Reset account credentials"],
  "evidence_sufficiency": "SUFFICIENT | PARTIAL | INSUFFICIENT",
  "insufficient_evidence_reason": "Explanation if evidence is missing or ambiguous"
}}
"""
    return prompt


def build_qa_prompt(incident: Incident, evidence_events: List[NormalizedEvent], user_question: str) -> str:
    """Construct conversational Q&A prompt strictly grounded on incident evidence."""
    evidence_lines = [
        f"- [Event ID: {e.event_id}] {e.timestamp.strftime('%H:%M:%S')} | {e.action.value} | User: {e.username or 'N/A'} | IP: {e.source_ip or 'N/A'} | {e.message}"
        for e in evidence_events
    ]
    evidence_block = "\n".join(evidence_lines)

    return f"""INCIDENT: {incident.title} (Severity: {incident.severity.value})
<evidence>
{evidence_block}
</evidence>

ANALYST QUESTION: {user_question}

INSTRUCTIONS:
Answer the analyst's question factually using ONLY the evidence in the <evidence> block. Always cite the corresponding [event_id: <uuid>]. If the evidence does not contain the answer, say "Based on the available log evidence, this information is not present."
"""
