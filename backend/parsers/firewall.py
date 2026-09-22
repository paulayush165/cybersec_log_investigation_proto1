"""Network Firewall Log Parser (UFW / iptables / syslog network flow)."""
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from backend.parsers.base import BaseLogParser
from backend.normalization.sanitizers import sanitize_string, sanitize_ip, resolve_syslog_timestamp


class FirewallLogParser(BaseLogParser):
    """Parses standard Linux UFW / iptables firewall log entries."""
    
    source_type_name: str = "firewall_network"

    # UFW / iptables format: 'Oct 12 14:10:01 host kernel: [UFW BLOCK] IN=eth0 OUT=eth1 SRC=192.168.1.50 DST=10.0.0.1 PROTO=TCP SPT=54321 DPT=4444...'
    FIREWALL_KV_REGEX = re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<host>[^\s]+)\s+kernel:\s*(?:\[(?P<tag>[^\]]+)\])?\s*(?P<kv_pairs>.*)$"
    )

    def parse_line(self, line: str, line_number: int = 0) -> Optional[Dict[str, Any]]:
        if not line.strip():
            return None

        match = self.FIREWALL_KV_REGEX.match(line)
        if not match:
            # Try CSV/simple key-value fallback
            if "SRC=" in line and "DST=" in line:
                raw_time = datetime.now(timezone.utc)
                kv_text = line
                tag = "FIREWALL"
            else:
                return {
                    "status": "partial_error",
                    "raw_log": line,
                    "line_number": line_number,
                    "error": "Line does not match UFW/iptables format"
                }
        else:
            data = match.groupdict()
            raw_time = resolve_syslog_timestamp(data.get("timestamp", ""))
            tag = data.get("tag", "FIREWALL")
            kv_text = data.get("kv_pairs", "")

        # Extract Key-Values
        kvs: Dict[str, str] = {}
        for token in kv_text.split():
            if "=" in token:
                k, v = token.split("=", 1)
                kvs[k] = v

        src_ip = sanitize_ip(kvs.get("SRC"))
        dst_ip = sanitize_ip(kvs.get("DST"))
        proto = kvs.get("PROTO", "TCP")
        src_port = int(kvs.get("SPT")) if kvs.get("SPT", "").isdigit() else None
        dst_port = int(kvs.get("DPT")) if kvs.get("DPT", "").isdigit() else None

        action = "BLOCKED" if "BLOCK" in tag.upper() or "DROP" in tag.upper() else "ALLOWED"
        severity = "HIGH" if (dst_port in [4444, 1337, 8888, 9999] or action == "BLOCKED") else "LOW"

        msg = f"[{tag}] {proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} ({action})"

        return {
            "status": "success",
            "source_type": self.source_type_name,
            "raw_timestamp": raw_time,
            "event_type": "network_flow",
            "severity": severity,
            "action": action,
            "username": None,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": proto,
            "message": sanitize_string(msg),
            "raw_log": line,
            "parser_metadata": {
                "in_interface": kvs.get("IN"),
                "out_interface": kvs.get("OUT"),
                "length": kvs.get("LEN"),
                "ttl": kvs.get("TTL"),
                "tag": tag
            },
            "line_number": line_number
        }
