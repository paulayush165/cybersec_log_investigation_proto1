"""Linux Authentication and Security Log Parser (auth.log / secure)."""
import re
from typing import Any, Dict, Optional
from backend.parsers.base import BaseLogParser
from backend.normalization.sanitizers import sanitize_string, sanitize_ip


class LinuxAuthParser(BaseLogParser):
    """Parses standard Linux auth.log / secure syslog files."""
    
    source_type_name: str = "linux_auth"

    # Standard syslog prefix: 'Mmm dd HH:MM:SS hostname process[pid]: message'
    SYSLOG_PREFIX_REGEX = re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<host>[^\s]+)\s+(?P<process>[a-zA-Z0-9_\-\.\(\)]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
    )

    # Event pattern matchers
    PATTERNS = [
        # SSH Failed Password
        (
            re.compile(r"Failed password for (?:invalid user )?(?P<username>[^\s]+) from (?P<src_ip>[^\s]+) port (?P<src_port>\d+)"),
            {
                "event_type": "authentication",
                "action": "FAILED",
                "severity": "HIGH",
            }
        ),
        # SSH Accepted Password/Publickey
        (
            re.compile(r"Accepted (?:password|publickey) for (?P<username>[^\s]+) from (?P<src_ip>[^\s]+) port (?P<src_port>\d+)"),
            {
                "event_type": "authentication",
                "action": "ACCEPTED",
                "severity": "INFO",
            }
        ),
        # Sudo command execution
        (
            re.compile(r"^\s*(?P<username>[^\s]+)\s*:\s+TTY=[^;]+;\s+PWD=[^;]+;\s+USER=(?P<target_user>[^;]+);\s+COMMAND=(?P<command>.*)$"),
            {
                "event_type": "privilege_escalation",
                "action": "COMMAND",
                "severity": "HIGH",
            }
        ),
        # PAM Authentication failure
        (
            re.compile(r"pam_unix\([^)]+\): authentication failure;.*rhost=(?P<src_ip>[^\s]*).*user=(?P<username>[^\s]+)"),
            {
                "event_type": "authentication",
                "action": "FAILED",
                "severity": "MEDIUM",
            }
        ),
        # User created (useradd)
        (
            re.compile(r"new user:\s+name=(?P<username>[^,]+),\s+UID=(?P<uid>\d+),\s+GID=(?P<gid>\d+)"),
            {
                "event_type": "account_management",
                "action": "CREATED",
                "severity": "HIGH",
            }
        ),
        # Session opened
        (
            re.compile(r"session opened for user (?P<username>[^\s]+) by"),
            {
                "event_type": "system_activity",
                "action": "ACCEPTED",
                "severity": "INFO",
            }
        ),
    ]

    def parse_line(self, line: str, line_number: int = 0) -> Optional[Dict[str, Any]]:
        if not line.strip():
            return None

        match = self.SYSLOG_PREFIX_REGEX.match(line)
        if not match:
            # Check if line starts directly without standard syslog prefix (e.g. timestamp already omitted)
            return {
                "status": "partial_error",
                "raw_log": line,
                "line_number": line_number,
                "error": "Line does not match standard syslog prefix"
            }

        data = match.groupdict()
        timestamp_str = data.get("timestamp", "")
        host = data.get("host", "")
        process = data.get("process", "")
        message = data.get("message", "")

        event_type = "system_activity"
        action = "OTHER"
        severity = "INFO"
        username = None
        src_ip = None
        src_port = None
        parser_meta: Dict[str, Any] = {
            "host": sanitize_string(host),
            "process": sanitize_string(process),
            "pid": data.get("pid"),
        }

        # Match specific security actions
        matched = False
        for pattern, defaults in self.PATTERNS:
            sub_match = pattern.search(message)
            if sub_match:
                matched = True
                event_type = defaults["event_type"]
                action = defaults["action"]
                severity = defaults["severity"]
                sub_dict = sub_match.groupdict()
                
                if "username" in sub_dict and sub_dict["username"]:
                    username = sanitize_string(sub_dict["username"])
                if "src_ip" in sub_dict and sub_dict["src_ip"]:
                    src_ip = sanitize_ip(sub_dict["src_ip"])
                if "src_port" in sub_dict and sub_dict["src_port"]:
                    try:
                        src_port = int(sub_dict["src_port"])
                    except ValueError:
                        pass
                if "command" in sub_dict and sub_dict["command"]:
                    parser_meta["command"] = sanitize_string(sub_dict["command"])
                if "target_user" in sub_dict and sub_dict["target_user"]:
                    parser_meta["target_user"] = sanitize_string(sub_dict["target_user"])
                break

        return {
            "status": "success",
            "source_type": self.source_type_name,
            "raw_timestamp": timestamp_str,
            "event_type": event_type,
            "severity": severity,
            "action": action,
            "username": username,
            "source_ip": src_ip,
            "source_port": src_port,
            "destination_ip": None,
            "destination_port": 22 if "sshd" in process else None,
            "protocol": "SSH" if "sshd" in process else "OTHER",
            "message": sanitize_string(message),
            "raw_log": line,
            "parser_metadata": parser_meta,
            "line_number": line_number
        }
