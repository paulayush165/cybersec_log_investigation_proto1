"""Automated Log Environment and Format Detector.

Analyzes raw unparsed log content, detects the origin environment/schema 
(Linux Auth, Apache/Nginx Web, Network Firewall, Windows Security),
and returns the appropriate parser instance with confidence metrics.
"""
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, Type

from backend.parsers.base import BaseLogParser
from backend.parsers.linux_auth import LinuxAuthParser
from backend.parsers.apache_web import ApacheWebParser
from backend.parsers.firewall import FirewallLogParser
from backend.parsers.windows_sec import WindowsSecurityParser


@dataclass
class LogDetectionResult:
    """Result of automated log environment detection."""
    format_key: str
    display_name: str
    confidence: float
    parser_class: Type[BaseLogParser]
    reason: str
    matched_lines: int
    total_sampled: int


class LogFormatDetector:
    """Intelligently detects the source environment and log schema from raw text."""

    # Pre-compiled detection heuristics
    FIREWALL_INDICATORS = re.compile(
        r"(?:\[UFW\s+(?:BLOCK|AUDIT|ALLOW)\]|kernel:\s*\[UFW|IN=[^\s]+\s+OUT=[^\s]+|SRC=[0-9a-fA-F\.:]+\s+DST=[0-9a-fA-F\.:]+.*PROTO=)",
        re.IGNORECASE
    )

    WEB_COMBINED_REGEX = re.compile(
        r'^\S+\s+\S+\s+\S+\s+\[\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+\-]\d{4}\]\s+"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+.*?\s+HTTP/\d\.\d"\s+\d{3}\s+',
        re.IGNORECASE
    )

    LINUX_AUTH_INDICATORS = re.compile(
        r"(?:sshd\[\d+\]:\s*(?:Failed|Accepted|Invalid|Disconnected)|sudo(?:\[\d+\])?:\s*.*COMMAND=|pam_unix\([^)]+\):\s*(?:authentication failure|session (?:opened|closed))|useradd\[\d+\]:|groupadd\[\d+\]:)",
        re.IGNORECASE
    )

    SYSLOG_GENERIC_TIMESTAMP = re.compile(
        r"^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+[^\s]+\s+",
        re.IGNORECASE
    )

    @classmethod
    def detect(cls, text_content: str, sample_limit: int = 40) -> LogDetectionResult:
        """
        Analyze raw log content and classify its environment automatically.
        
        Args:
            text_content: The raw text of the log file.
            sample_limit: Maximum number of non-empty lines to sample for scoring.
            
        Returns:
            LogDetectionResult with format_key, display_name, confidence, parser_class, and reason.
        """
        trimmed = text_content.strip()
        if not trimmed:
            return LogDetectionResult(
                format_key="linux_auth",
                display_name="Linux Authentication (Default)",
                confidence=0.0,
                parser_class=LinuxAuthParser,
                reason="Empty file content provided; defaulting to Linux Auth.",
                matched_lines=0,
                total_sampled=0
            )

        # 1. Check for JSON / Windows Security Event Dataset
        if trimmed.startswith(("{", "[")):
            try:
                parsed_json = json.loads(trimmed)
                if isinstance(parsed_json, list) and len(parsed_json) > 0:
                    sample_item = parsed_json[0]
                    if isinstance(sample_item, dict) and any(
                        k in sample_item for k in ("EventID", "event_id", "TargetUserName", "WorkstationName", "LogonType")
                    ):
                        return LogDetectionResult(
                            format_key="windows_security",
                            display_name="Windows Security Event Dataset (JSON)",
                            confidence=0.99,
                            parser_class=WindowsSecurityParser,
                            reason=f"Parsed JSON array with Windows Event schema (EventID: {sample_item.get('EventID')}).",
                            matched_lines=len(parsed_json),
                            total_sampled=len(parsed_json)
                        )
                elif isinstance(parsed_json, dict) and any(
                    k in parsed_json for k in ("EventID", "event_id", "TargetUserName", "WorkstationName")
                ):
                    return LogDetectionResult(
                        format_key="windows_security",
                        display_name="Windows Security Event Record (JSON)",
                        confidence=0.99,
                        parser_class=WindowsSecurityParser,
                        reason="Parsed JSON object with Windows Event schema.",
                        matched_lines=1,
                        total_sampled=1
                    )
            except Exception:
                pass  # Not valid JSON, continue with line-based analysis

        # 2. Sample non-empty lines
        lines = [line.strip() for line in trimmed.splitlines() if line.strip() and not line.strip().startswith("#")]
        sample = lines[:sample_limit]
        total_sample = len(sample)

        if total_sample == 0:
            return LogDetectionResult(
                format_key="linux_auth",
                display_name="Linux Authentication (Default)",
                confidence=0.0,
                parser_class=LinuxAuthParser,
                reason="No non-comment lines found; defaulting to Linux Auth.",
                matched_lines=0,
                total_sampled=0
            )

        # 3. Score line-by-line matches
        fw_matches = 0
        web_matches = 0
        auth_matches = 0
        win_jsonl_matches = 0

        for line in sample:
            # Check JSON Lines for Windows
            if line.startswith("{") and line.endswith("}"):
                try:
                    obj = json.loads(line)
                    if "EventID" in obj or "event_id" in obj:
                        win_jsonl_matches += 1
                        continue
                except Exception:
                    pass

            # Check Firewall
            if cls.FIREWALL_INDICATORS.search(line) or ("SRC=" in line and "DST=" in line and "PROTO=" in line):
                fw_matches += 1
                continue

            # Check Apache/Nginx Web
            if cls.WEB_COMBINED_REGEX.search(line) or ('" 200 ' in line or '" 404 ' in line or '" 403 ' in line or '" 500 ' in line):
                if any(m in line for m in ('"GET ', '"POST ', '"PUT ', '"DELETE ', '"HEAD ')):
                    web_matches += 1
                    continue

            # Check Linux Auth
            if cls.LINUX_AUTH_INDICATORS.search(line):
                auth_matches += 1
                continue
            elif cls.SYSLOG_GENERIC_TIMESTAMP.search(line) and any(w in line for w in ("password", "session", "user", "auth", "login")):
                auth_matches += 1
                continue

        # 4. Evaluate scores and pick winner
        scores = {
            "windows_security": win_jsonl_matches,
            "firewall_network": fw_matches,
            "apache_web": web_matches,
            "linux_auth": auth_matches
        }

        best_key = max(scores, key=scores.get)
        best_count = scores[best_key]

        if best_count > 0:
            confidence = min(0.99, round(best_count / total_sample + 0.2, 2))
            
            if best_key == "windows_security":
                return LogDetectionResult(
                    format_key="windows_security",
                    display_name="Windows Security Event Dataset",
                    confidence=confidence,
                    parser_class=WindowsSecurityParser,
                    reason=f"Matched Windows Security Event schema on {best_count}/{total_sample} lines.",
                    matched_lines=best_count,
                    total_sampled=total_sample
                )
            elif best_key == "firewall_network":
                return LogDetectionResult(
                    format_key="firewall_network",
                    display_name="Network Firewall Log (UFW / iptables)",
                    confidence=confidence,
                    parser_class=FirewallLogParser,
                    reason=f"Matched packet flow & UFW network telemetry on {best_count}/{total_sample} lines.",
                    matched_lines=best_count,
                    total_sampled=total_sample
                )
            elif best_key == "apache_web":
                return LogDetectionResult(
                    format_key="apache_web",
                    display_name="Apache / Nginx Web Access Log",
                    confidence=confidence,
                    parser_class=ApacheWebParser,
                    reason=f"Matched HTTP access requests and status codes on {best_count}/{total_sample} lines.",
                    matched_lines=best_count,
                    total_sampled=total_sample
                )
            else:
                return LogDetectionResult(
                    format_key="linux_auth",
                    display_name="Linux Authentication (auth.log / secure)",
                    confidence=confidence,
                    parser_class=LinuxAuthParser,
                    reason=f"Matched SSH, sudo, and PAM authentication patterns on {best_count}/{total_sample} lines.",
                    matched_lines=best_count,
                    total_sampled=total_sample
                )

        # 5. Fallback Heuristics when pattern counts are zero
        # Check first line indicators
        first_line = sample[0]
        if "HTTP/" in first_line:
            return LogDetectionResult(
                format_key="apache_web",
                display_name="Apache / Nginx Web Access Log",
                confidence=0.75,
                parser_class=ApacheWebParser,
                reason="Detected HTTP request signature in initial log line.",
                matched_lines=1,
                total_sampled=total_sample
            )
        elif "kernel:" in first_line or "IN=" in first_line:
            return LogDetectionResult(
                format_key="firewall_network",
                display_name="Network Firewall Log (UFW / iptables)",
                confidence=0.75,
                parser_class=FirewallLogParser,
                reason="Detected kernel network flow markers in initial log line.",
                matched_lines=1,
                total_sampled=total_sample
            )
        else:
            return LogDetectionResult(
                format_key="linux_auth",
                display_name="Linux Authentication (auth.log / secure)",
                confidence=0.70,
                parser_class=LinuxAuthParser,
                reason="Standard Syslog structure identified; routed to Linux Auth parser.",
                matched_lines=1,
                total_sampled=total_sample
            )

    @classmethod
    def get_parser(cls, text_content: str) -> Tuple[BaseLogParser, LogDetectionResult]:
        """Convenience method to return both the instantiated parser and the detection metadata."""
        detection = cls.detect(text_content)
        parser = detection.parser_class()
        return parser, detection

