"""Compare PCs: diff two JSON reports, e.g. a broken PC against a working one."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .export import SCHEMA


@dataclass
class Difference:
    check_id: str
    title: str
    item: str
    left: str
    right: str
    important: bool


# (check id, fact key, label) pairs that explain most "works on that PC" cases
KEY_FACTS = [
    ("ip_config", "dhcp", "Uses DHCP"), ("ip_config", "prefix", "Subnet prefix"),
    ("ip_config", "gateway", "Default gateway"), ("ip_config", "dns_servers", "DNS servers"),
    ("link_speed", "mbps", "Link speed (Mbps)"), ("vlan", "vlan", "VLAN ID"),
    ("mtu", "mtu", "Path MTU"), ("proxy", "server", "Proxy server"), ("proxy", "pac", "PAC script"),
    ("firewall", "public_on_lan", "Public profile on LAN"), ("firewall", "disabled", "Firewall off for"),
    ("uptime", "pending", "Restart pending"), ("services", "stopped", "Stopped services"), ("vpn", "active", "Active VPN"),
]


def load_report(path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot read report: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or not isinstance(data.get("results"), list):
        raise ValueError("Not a NetGit JSON report.")
    return data


def _text(value) -> str:
    if value is None or value == "" or value == []:
        return "-"
    if isinstance(value, list):
        return ", ".join(map(str, value))
    return str(value)


def compare_reports(left: dict, right: dict) -> list[Difference]:
    a = {r["check_id"]: r for r in left["results"]}
    b = {r["check_id"]: r for r in right["results"]}
    differences = []
    for check_id in dict.fromkeys([*a, *b]):
        x, y = a.get(check_id, {}), b.get(check_id, {})
        title = x.get("title") or y.get("title") or check_id
        sx, sy = x.get("status", "-"), y.get("status", "-")
        if sx != sy:
            differences.append(Difference(check_id, title, "Status", sx, sy, "FAIL" in (sx, sy)))
    for check_id, key, label in KEY_FACTS:
        if check_id not in a or check_id not in b:
            continue
        x, y = a[check_id].get("facts", {}), b[check_id].get("facts", {})
        if key in x and key in y and x[key] != y[key]:
            differences.append(Difference(check_id, a[check_id]["title"], label,
                                          _text(x[key]), _text(y[key]), check_id == "ip_config"))
    return sorted(differences, key=lambda d: not d.important)
