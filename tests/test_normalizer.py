"""Unit tests for CEM Normalizer."""
from backend.parsers.linux_auth import LinuxAuthParser
from backend.normalization.normalizer import EventNormalizer
from backend.models.events import SeverityLevel, EventAction, SourceType


def test_event_normalizer_conversion():
    parser = LinuxAuthParser()
    normalizer = EventNormalizer()
    
    line = "Oct 12 14:02:01 srv-linux-01 sshd[12845]: Failed password for invalid user admin from 192.168.1.50 port 45231 ssh2"
    token_dict = parser.parse_line(line, 1)
    
    event = normalizer.normalize_token_dict(token_dict)
    assert event is not None
    assert event.source_type == SourceType.LINUX_AUTH
    assert event.action == EventAction.FAILED
    assert event.username == "admin"
    assert event.source_ip == "192.168.1.50"
    assert event.source_port == 45231
    assert event.timestamp is not None
