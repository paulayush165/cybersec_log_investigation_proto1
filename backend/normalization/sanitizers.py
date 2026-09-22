"""Sanitization and timestamp resolution utilities."""
import re
import ipaddress
from datetime import datetime, timezone
from typing import Optional


def sanitize_string(val: Optional[str], max_len: int = 4096) -> str:
    """Sanitize string by stripping null bytes and dangerous control chars."""
    if not val:
        return ""
    # Remove null bytes and non-printable control characters except newline and tab
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(val))
    return cleaned[:max_len].strip()


def sanitize_ip(ip_str: Optional[str]) -> Optional[str]:
    """Validate and normalize IPv4 / IPv6 address."""
    if not ip_str:
        return None
    ip_str = ip_str.strip()
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return str(ip_obj)
    except ValueError:
        return None


def resolve_syslog_timestamp(date_str: str, ref_year: Optional[int] = None) -> datetime:
    """
    Parse standard syslog timestamp (e.g., 'Oct 12 14:02:01' or '2026-10-12T14:02:01Z')
    and infer the correct year with rollover handling.
    """
    now = datetime.now(timezone.utc)
    current_year = ref_year or now.year
    date_str = date_str.strip()

    # Try ISO-8601 first
    try:
        # Replace trailing Z with UTC offset
        iso_str = date_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        pass

    # Standard syslog format: 'Mmm dd HH:MM:SS' or 'Mmm  d HH:MM:SS'
    try:
        # Normalize double spaces in single-digit day
        normalized_str = re.sub(r"\s+", " ", date_str)
        dt_naive = datetime.strptime(f"{current_year} {normalized_str}", "%Y %b %d %H:%M:%S")
        
        # Rollover check: If parsed month is significantly in the future compared to current month,
        # it likely belongs to previous year.
        if dt_naive.month > now.month + 6:
            dt_naive = dt_naive.replace(year=current_year - 1)
            
        return dt_naive.replace(tzinfo=timezone.utc)
    except ValueError:
        # Fallback to current time if unparseable
        return now
