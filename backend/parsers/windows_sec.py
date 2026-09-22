"""Windows Security Event Dataset Parser (JSON / CSV exports)."""
import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional
from backend.parsers.base import BaseLogParser
from backend.normalization.sanitizers import sanitize_string, sanitize_ip


class WindowsSecurityParser(BaseLogParser):
    """Parses Windows Security Event dataset exports (JSON / CSV formatted records)."""
    
    source_type_name: str = "windows_security"

    EVENT_MAPPINGS = {
        4624: {
            "name": "An account was successfully logged on",
            "event_type": "authentication",
            "action": "ACCEPTED",
            "severity": "INFO"
        },
        4625: {
            "name": "An account failed to log on",
            "event_type": "authentication",
            "action": "FAILED",
            "severity": "HIGH"
        },
        4720: {
            "name": "A user account was created",
            "event_type": "account_management",
            "action": "CREATED",
            "severity": "HIGH"
        },
        4672: {
            "name": "Special privileges assigned to new logon",
            "event_type": "privilege_escalation",
            "action": "COMMAND",
            "severity": "HIGH"
        }
    }

    def parse_line(self, line: str, line_number: int = 0) -> Optional[Dict[str, Any]]:
        if not line.strip():
            return None

        # Try parsing JSON line
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return {
                "status": "partial_error",
                "raw_log": line,
                "line_number": line_number,
                "error": "Record is not valid JSON"
            }

        event_id = int(record.get("EventID") or record.get("event_id") or 0)
        timestamp_str = record.get("TimeCreated") or record.get("timestamp") or ""

        try:
            dt = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        except Exception:
            dt = datetime.now(timezone.utc)

        mapping = self.EVENT_MAPPINGS.get(event_id, {
            "name": f"Windows Event {event_id}",
            "event_type": "system_activity",
            "action": "OTHER",
            "severity": "INFO"
        })

        target_user = sanitize_string(record.get("TargetUserName") or record.get("username"))
        src_ip = sanitize_ip(record.get("IpAddress") or record.get("source_ip"))
        src_port = int(record.get("IpPort")) if str(record.get("IpPort", "")).isdigit() else None
        workstation = sanitize_string(record.get("WorkstationName") or record.get("host"))

        msg = f"[EventID {event_id}] {mapping['name']} (User: {target_user or 'SYSTEM'})"

        return {
            "status": "success",
            "source_type": self.source_type_name,
            "raw_timestamp": dt,
            "event_type": mapping["event_type"],
            "severity": mapping["severity"],
            "action": mapping["action"],
            "username": target_user,
            "source_ip": src_ip,
            "destination_ip": "10.0.0.20",  # DC / Host IP
            "source_port": src_port,
            "destination_port": 445 if event_id in [4624, 4625] else None,
            "protocol": "SMB/RPC",
            "message": sanitize_string(msg),
            "raw_log": line,
            "parser_metadata": {
                "event_id": event_id,
                "workstation": workstation,
                "logon_type": record.get("LogonType"),
                "status_code": record.get("Status")
            },
            "line_number": line_number
        }

    def parse_text(self, text_content: str) -> List[Dict[str, Any]]:
        # Check if entire text is a JSON array
        trimmed = text_content.strip()
        if trimmed.startswith("[") and trimmed.endswith("]"):
            try:
                items = json.loads(trimmed)
                results = []
                for idx, item in enumerate(items, start=1):
                    res = self.parse_line(json.dumps(item), idx)
                    if res:
                        results.append(res)
                return results
            except Exception:
                pass
        return super().parse_text(text_content)
