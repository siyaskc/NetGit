"""Scan modules, the checks each one covers and the quick presets. Pure data."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Module:
    key: str
    group: str
    label: str
    check_ids: tuple = ()      # core checks it switches on; modules may share a check
    stage: str = ""            # extra engine that runs after the core checks


GROUPS = ("IT Support", "Networking", "Topology", "Security")

MODULES: tuple[Module, ...] = (
    Module("physical", "IT Support", "Physical, Adapter & Wi-Fi",
           ("adapter", "link_speed", "mac_random", "wifi")),
    Module("ip", "IT Support", "IP, DHCP & Gateway",
           ("apipa", "ip_config", "ip_conflict", "gateway", "internet", "ipv6", "ports")),
    Module("dns", "IT Support", "DNS, Proxy & Hosts", ("dns", "hosts", "proxy", "vpn")),
    Module("services", "IT Support", "Windows Services & Time Sync", ("firewall", "services", "uptime", "ntp")),
    Module("path", "Networking", "Path-MTU & Hop Trace", ("mtu", "tracert")),
    Module("latency", "Networking", "Live Latency & Jitter", stage="latency"),
    Module("vlan", "Topology", "VLAN & MAC Conflict Check", ("mac_random", "arp", "vlan", "ip_conflict")),
    Module("topology", "Topology", "Local Topology & Neighbor Map", ("gateway", "arp", "tracert"), stage="topology"),
    Module("sweep", "Security", "Built-in Port & LAN Sweep", stage="sweep"),
    Module("tls", "Security", "SSL/TLS Certificate & DPI Inspection", stage="tls"),
    Module("audit", "Security", "HTTP/DNS Security & Firewall Audit", ("firewall", "ports"), "audit"),
)

BY_KEY = {m.key: m for m in MODULES}
IT_DEFAULT = ("physical", "ip", "dns", "services")

# key -> (button label, modules it ticks)
PRESETS = {
    "it": ("IT Support (Default)", IT_DEFAULT),
    "network": ("Network Engineer", (*IT_DEFAULT, "path", "latency", "vlan", "topology")),
    "topology": ("Topology & Path", ("physical", "ip", "path", "vlan", "topology")),
    "security": ("Security Audit", ("dns", "sweep", "tls", "audit")),
    "all": ("Select All", tuple(m.key for m in MODULES)),
}


def ordered(selected) -> list[Module]:
    return [m for m in MODULES if m.key in set(selected)]


def check_ids(selected) -> set[str]:
    return {check for m in ordered(selected) for check in m.check_ids}


def preset_for(selected) -> str:
    """The preset that matches the ticked boxes exactly, or '' for a custom mix."""
    wanted = set(selected)
    return next((key for key, (_, modules) in PRESETS.items() if set(modules) == wanted), "")
