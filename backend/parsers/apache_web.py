"""Apache and Nginx Web Access Log Parser."""
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from backend.parsers.base import BaseLogParser
from backend.normalization.sanitizers import sanitize_string, sanitize_ip


class ApacheWebParser(BaseLogParser):
    """Parses Apache / Nginx Combined Access Logs."""
    
    source_type_name: str = "apache_web"

    # Combined Log Format: 127.0.0.1 - user [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://..." "Mozilla/..."
    COMBINED_LOG_REGEX = re.compile(
        r'^(?P<client_ip>[^\s]+)\s+(?P<ident>[^\s]+)\s+(?P<auth_user>[^\s]+)\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>[^\s]+)\s+(?P<http_version>[^"]+)"\s+(?P<status_code>\d{3})\s+(?P<bytes_sent>[^\s]+)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?$'
    )

    # Attack signature heuristics
    SQLI_REGEX = re.compile(r"(union\s+select|select\s+.*\s+from|'\s*or\s*'1'='1|benchmark\(|sleep\()", re.IGNORECASE)
    PATH_TRAVERSAL_REGEX = re.compile(r"(\.\./\.\./|/etc/passwd|/windows/win\.ini|cmd\.exe|/bin/sh)", re.IGNORECASE)
    XSS_REGEX = re.compile(r"(<script|javascript:|alert\(|onerror=)", re.IGNORECASE)

    def parse_line(self, line: str, line_number: int = 0) -> Optional[Dict[str, Any]]:
        if not line.strip():
            return None

        match = self.COMBINED_LOG_REGEX.match(line)
        if not match:
            return {
                "status": "partial_error",
                "raw_log": line,
                "line_number": line_number,
                "error": "Line does not match Apache/Nginx Combined Log Format"
            }

        data = match.groupdict()
        client_ip = sanitize_ip(data.get("client_ip"))
        username = data.get("auth_user")
        if username == "-":
            username = None
        else:
            username = sanitize_string(username)

        timestamp_str = data.get("timestamp", "")
        # Parse timestamp: '12/Oct/2026:14:00:15 +0000'
        try:
            dt = datetime.strptime(timestamp_str.split()[0], "%d/%b/%Y:%H:%M:%S")
            dt = dt.replace(tzinfo=timezone.utc)
        except Exception:
            dt = datetime.now(timezone.utc)

        method = data.get("method", "GET")
        uri = sanitize_string(data.get("uri", "/"))
        status_code = int(data.get("status_code", 200))
        user_agent = sanitize_string(data.get("user_agent", ""))

        import urllib.parse
        decoded_uri = urllib.parse.unquote(uri)

        # Attack classification
        severity = "INFO"
        action = "ALLOWED" if status_code < 400 else "BLOCKED"
        threat_type = None

        if self.SQLI_REGEX.search(decoded_uri):
            severity = "HIGH"
            threat_type = "SQL Injection Probe"
        elif self.PATH_TRAVERSAL_REGEX.search(decoded_uri):
            severity = "HIGH"
            threat_type = "Path Traversal Probe"
        elif self.XSS_REGEX.search(decoded_uri):
            severity = "MEDIUM"
            threat_type = "Cross-Site Scripting Probe"
        elif status_code in [401, 403]:
            severity = "MEDIUM"
            action = "FAILED"
        elif status_code >= 500:
            severity = "MEDIUM"

        msg = f"{method} {uri} -> HTTP {status_code}"
        if threat_type:
            msg = f"[{threat_type}] {msg}"

        return {
            "status": "success",
            "source_type": self.source_type_name,
            "raw_timestamp": dt,
            "event_type": "web_request",
            "severity": severity,
            "action": action,
            "username": username,
            "source_ip": client_ip,
            "destination_ip": "192.168.1.10",  # Web server host IP
            "source_port": None,
            "destination_port": 80 if "HTTP" in uri else 443,
            "protocol": "HTTP",
            "message": msg,
            "raw_log": line,
            "parser_metadata": {
                "http_method": method,
                "uri": uri,
                "status_code": status_code,
                "user_agent": user_agent,
                "threat_type": threat_type
            },
            "line_number": line_number
        }
