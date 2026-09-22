"""Unit tests for Log Parsers."""
from backend.parsers.linux_auth import LinuxAuthParser
from backend.models.events import SourceType, EventAction, EventType


def test_linux_auth_parser_ssh_failed():
    parser = LinuxAuthParser()
    line = "Oct 12 14:02:01 srv-linux-01 sshd[12845]: Failed password for invalid user admin from 192.168.1.50 port 45231 ssh2"
    result = parser.parse_line(line, 1)
    
    assert result is not None
    assert result["status"] == "success"
    assert result["username"] == "admin"
    assert result["source_ip"] == "192.168.1.50"
    assert result["source_port"] == 45231
    assert result["action"] == "FAILED"
    assert result["event_type"] == "authentication"


def test_linux_auth_parser_ssh_accepted():
    parser = LinuxAuthParser()
    line = "Oct 12 14:05:22 srv-linux-01 sshd[12990]: Accepted password for root from 192.168.1.50 port 45232 ssh2"
    result = parser.parse_line(line, 2)
    
    assert result is not None
    assert result["status"] == "success"
    assert result["username"] == "root"
    assert result["source_ip"] == "192.168.1.50"
    assert result["action"] == "ACCEPTED"


def test_linux_auth_parser_sudo():
    parser = LinuxAuthParser()
    line = "Oct 12 14:06:10 srv-linux-01 sudo:   root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash"
    result = parser.parse_line(line, 3)
    
    assert result is not None
    assert result["action"] == "COMMAND"
    assert result["event_type"] == "privilege_escalation"
    assert result["parser_metadata"]["command"] == "/bin/bash"


def test_linux_auth_parser_malformed():
    parser = LinuxAuthParser()
    line = "This is a completely garbage unformatted line"
    result = parser.parse_line(line, 4)
    
    assert result is not None
    assert result["status"] == "partial_error"


def test_apache_web_parser():
    from backend.parsers.apache_web import ApacheWebParser
    parser = ApacheWebParser()
    line = '192.168.1.50 - - [12/Oct/2026:14:00:30 +0000] "GET /products.php?id=1%27%20UNION%20SELECT%201,username,password%20FROM%20users-- HTTP/1.1" 403 280 "-" "sqlmap/1.5"'
    result = parser.parse_line(line, 1)
    
    assert result is not None
    assert result["status"] == "success"
    assert result["source_ip"] == "192.168.1.50"
    assert result["severity"] == "HIGH"
    assert "SQL Injection Probe" in result["message"]


def test_firewall_parser():
    from backend.parsers.firewall import FirewallLogParser
    parser = FirewallLogParser()
    line = "Oct 12 14:10:01 firewall-01 kernel: [UFW BLOCK] IN=eth0 OUT=eth1 MAC=00:11:22:33:44:55 SRC=192.168.1.185 DST=45.33.32.156 LEN=60 TTL=64 PROTO=TCP SPT=49152 DPT=4444"
    result = parser.parse_line(line, 1)
    
    assert result is not None
    assert result["status"] == "success"
    assert result["source_ip"] == "192.168.1.185"
    assert result["destination_ip"] == "45.33.32.156"
    assert result["destination_port"] == 4444
    assert result["action"] == "BLOCKED"


def test_windows_sec_parser():
    from backend.parsers.windows_sec import WindowsSecurityParser
    parser = WindowsSecurityParser()
    line = '{"EventID": 4625, "TimeCreated": "2026-10-12T14:15:01Z", "TargetUserName": "Administrator", "IpAddress": "192.168.1.185"}'
    result = parser.parse_line(line, 1)
    
    assert result is not None
    assert result["status"] == "success"
    assert result["username"] == "Administrator"
    assert result["source_ip"] == "192.168.1.185"
    assert result["action"] == "FAILED"
    assert result["severity"] == "HIGH"
