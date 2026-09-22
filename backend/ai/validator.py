"""Zero-Hallucination Verification and Evidence Grounding Filter."""
import re
import uuid
import logging
from typing import Set, Tuple, List, Dict, Any

from backend.models.incidents import AIInvestigationSummary

logger = logging.getLogger(__name__)

UUID_REGEX = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


class GroundingValidator:
    """Validates that all event IDs cited by the AI model actually exist in the forensic evidence."""

    @staticmethod
    def verify_and_filter_summary(
        summary: AIInvestigationSummary,
        valid_event_ids: Set[uuid.UUID]
    ) -> Tuple[AIInvestigationSummary, Dict[str, Any]]:
        """
        Verify that all event_ids cited in observed_evidence and summary exist in valid_event_ids.
        Returns the sanitized summary and a validation audit report.
        """
        valid_id_strings = {str(eid).lower() for eid in valid_event_ids}
        
        valid_citations = 0
        hallucinated_citations = 0
        cleaned_evidence_items = []

        # Validate structured observed evidence items
        for item in summary.observed_evidence:
            claimed_ids = item.get("event_ids", [])
            valid_for_item = []
            
            for cid in claimed_ids:
                cid_str = str(cid).lower()
                if cid_str in valid_id_strings:
                    valid_for_item.append(cid)
                    valid_citations += 1
                else:
                    hallucinated_citations += 1
                    logger.warning(f"Stripped hallucinated Event ID cited by AI: {cid}")

            # Also scan claim text for inline UUIDs
            inline_uuids = UUID_REGEX.findall(item.get("claim", ""))
            for u in inline_uuids:
                if u.lower() in valid_id_strings:
                    valid_citations += 1
                else:
                    hallucinated_citations += 1
                    logger.warning(f"Found hallucinated inline Event ID in claim: {u}")

            cleaned_evidence_items.append({
                "claim": item.get("claim", ""),
                "event_ids": valid_for_item
            })

        # Scan incident summary text for inline UUIDs
        summary_uuids = UUID_REGEX.findall(summary.incident_summary)
        for u in summary_uuids:
            if u.lower() in valid_id_strings:
                valid_citations += 1
            else:
                hallucinated_citations += 1
                logger.warning(f"Found hallucinated inline Event ID in incident summary: {u}")

        total_citations = valid_citations + hallucinated_citations
        fidelity_score = (valid_citations / total_citations) if total_citations > 0 else 1.0

        summary.observed_evidence = cleaned_evidence_items

        report = {
            "valid_citations_count": valid_citations,
            "hallucinated_citations_count": hallucinated_citations,
            "grounding_fidelity_score": round(fidelity_score, 3),
            "is_fully_grounded": (hallucinated_citations == 0)
        }

        return summary, report
