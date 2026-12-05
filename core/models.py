"""Shared data models for diagnostics."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    INFO = "INFO"   # informational or not applicable
    SKIP = "SKIP"   # could not be measured; never treated as healthy


class Layer(str, Enum):
    LINK = "Physical & Link (L1/L2)"
    IP = "IP, DHCP & Routing (L3)"
    OS = "Firewall, Services & Ports (L4/OS)"
    APP = "DNS, Proxy, VPN & Enterprise (L7)"
    SEC = "Security Audit"


@dataclass
class CheckResult:
    status: Status
    summary: str
    details: list[str] = field(default_factory=list)
    recommendation: str = ""
    fix_command: str = ""          # displayed/copied only, never executed
    facts: dict[str, Any] = field(default_factory=dict)  # input for the AI engine
    check_id: str = ""
    title: str = ""
    layer: str = ""
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


@dataclass
class ScanOptions:
    """Optional user-supplied test targets. Validated before use."""
    smb_host: str = ""
    rdp_host: str = ""
    ntp_server: str = "time.windows.com"
    event_log_days: int = 7
