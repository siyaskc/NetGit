"""Linux network collection: the same snapshot shape the Windows script produces.

Everything is read-only (`ip -j ...`, /sys, /proc, /etc) and parsed by pure functions so it can be
tested with canned output on any host.
"""
from __future__ import annotations

import json
import re

from .runner import CollectionError

VIRTUAL_PREFIXES = ("lo", "veth", "docker", "br-", "virbr", "vmnet", "vboxnet", "tun", "tap", "wg",
                    "tailscale", "zt", "dummy", "ifb", "bond", "team", "vnet", "cni", "flannel", "kube",
                    "podman", "lxc", "lxd", "ip6tnl", "sit", "gre", "nlmon")
STUB_RESOLVERS = ("127.0.0.53", "127.0.0.54", "127.0.0.1", "::1")


def _json(text: str, what: str):
    try:
        return json.loads(text) if text.strip() else []
    except json.JSONDecodeError as exc:
        raise CollectionError(f"unexpected {what} output: {exc}") from exc


def is_virtual_name(name: str) -> bool:
    return name.startswith(VIRTUAL_PREFIXES)


def parse_wireless_names(proc_net_wireless: str) -> set[str]:
    names = set()
    for line in proc_net_wireless.splitlines()[2:]:
        head, sep, _ = line.partition(":")
        if sep and head.strip():
            names.add(head.strip())
    return names


def parse_resolv_conf(text: str) -> list[str]:
    servers = []
    for line in text.splitlines():
        parts = line.split("#")[0].split()
        if len(parts) >= 2 and parts[0] == "nameserver" and parts[1] not in servers:
            servers.append(parts[1].split("%")[0])
    return servers


def parse_os_release(text: str) -> str:
    from .osinfo import parse_os_release as parse
    return parse(text)


def _vlan_id(link: dict) -> str:
    info = link.get("linkinfo") or {}
    if info.get("info_kind") == "vlan":
        return str((info.get("info_data") or {}).get("id", ""))
    return ""


def _speed_bps(raw: str) -> float:
    try:
        mbps = int(raw.strip())
    except ValueError:
        return 0.0
    return mbps * 1_000_000.0 if mbps > 0 else 0.0


def _speed_label(bps: float) -> str:
    if not bps:
        return ""
    return f"{bps / 1e9:g} Gbps" if bps >= 1e9 else f"{bps / 1e6:g} Mbps"


def build_snapshot(addr: list, route4: list, route6: list, sys_info: dict, wireless: set[str],
                   dns_servers: list[str], computer: dict) -> dict:
    """Assemble the snapshot dict. `sys_info[name]` holds raw text read from /sys/class/net/<name>/."""
    routes_all = [*route4, *route6]
    dhcp_devs = {r.get("dev") for r in routes_all if r.get("protocol") == "dhcp"}
    adapters, addresses, interfaces, routes, dns = [], [], [], [], []
    for link in addr:
        name, index = link.get("ifname", ""), link.get("ifindex")
        if not name or index is None or name == "lo":
            continue
        info = sys_info.get(name, {})
        flags = link.get("flags", [])
        operstate = (link.get("operstate") or info.get("operstate") or "UNKNOWN").upper()
        carrier = info.get("carrier", "").strip()
        up = "UP" in flags and operstate in ("UP", "UNKNOWN") and carrier != "0"
        connected = up and carrier != "0"
        bps = _speed_bps(info.get("speed", ""))
        duplex = info.get("duplex", "").strip().lower()
        is_wifi = name in wireless
        virtual = is_virtual_name(name) or not info.get("physical", False)
        adapters.append({
            "name": name, "description": info.get("driver") or name, "index": index,
            "status": "Up" if up else "Disconnected" if "UP" in flags else "Disabled",
            "media_state": "Connected" if connected else "Disconnected",
            "media_type": "Native 802.11" if is_wifi else "802.3",
            "speed_bps": bps, "link_speed": _speed_label(bps),
            "full_duplex": True if duplex == "full" else False if duplex == "half" else None,
            "mac": (link.get("address") or "").upper().replace(":", "-"),
            "physical": not virtual, "virtual": virtual, "vlan": _vlan_id(link),
        })
        dynamic_v4 = False
        for item in link.get("addr_info", []):
            family = "IPv6" if item.get("family") == "inet6" else "IPv4" if item.get("family") == "inet" else ""
            if not family:
                continue
            dynamic = bool(item.get("dynamic"))
            if family == "IPv4":
                dynamic_v4 = dynamic_v4 or dynamic
            scope = item.get("scope", "")
            addresses.append({
                "index": index, "alias": name, "address": item.get("local", ""),
                "prefix": int(item.get("prefixlen", 0)), "family": family,
                "state": "Tentative" if item.get("tentative") else "Duplicate" if item.get("dadfailed") else "Preferred",
                "origin": ("Dhcp" if family == "IPv4" else "RouterAdvertisement") if dynamic
                          else "WellKnown" if scope == "link" else "Manual",
            })
        interfaces.append({"index": index, "family": "IPv4",
                           "dhcp": "Enabled" if dynamic_v4 or name in dhcp_devs else "Disabled",
                           "mtu": float(link.get("mtu") or 0), "metric": 0})
        interfaces.append({"index": index, "family": "IPv6", "dhcp": "Disabled",
                           "mtu": float(link.get("mtu") or 0), "metric": 0})
        if up:
            dns.append({"index": index, "servers": list(dns_servers)})
    index_of = {a["name"]: a["index"] for a in adapters}
    for family_routes, prefix_default in ((route4, "0.0.0.0/0"), (route6, "::/0")):
        for route in family_routes:
            if route.get("dst") != "default" or route.get("dev") not in index_of:
                continue
            routes.append({"index": index_of[route["dev"]], "prefix": prefix_default,
                           "next_hop": route.get("gateway", "") or ("0.0.0.0" if prefix_default[0] == "0" else "::"),
                           "metric": int(route.get("metric", 0))})
    return {"computer": computer, "adapters": adapters, "ip_addresses": addresses,
            "ip_interfaces": interfaces, "routes": routes, "dns": dns, "profiles": [], "errors": []}


_SYS_FILES = ("operstate", "carrier", "speed", "duplex")


def collect(runner) -> dict:
    errors: list[str] = []

    def ip_json(*args):
        res = runner.run(["ip", "-j", *args], timeout=15)
        if not res.ran or res.returncode != 0:
            reason = (res.error or res.stderr.strip() or "ip command failed").splitlines()[0]
            if "not installed" in reason:
                reason += " (install the iproute2 package)"
            raise CollectionError(reason)
        return _json(res.stdout, "ip")

    addr = ip_json("-d", "addr", "show")
    try:
        route4 = ip_json("route", "show")
    except CollectionError as exc:
        route4 = []
        errors.append(f"routes: {exc}")
    try:
        route6 = ip_json("-6", "route", "show")
    except CollectionError:
        route6 = []

    def read(path: str) -> str:
        try:
            return runner.read_text(path)
        except OSError:
            return ""

    sys_info = {}
    for link in addr:
        name = link.get("ifname", "")
        if not name or "/" in name:
            continue
        base = f"/sys/class/net/{name}/"
        entry = {key: read(base + key) for key in _SYS_FILES}
        uevent = read(base + "device/uevent")
        entry["physical"] = bool(uevent)
        match = re.search(r"^DRIVER=(\S+)", uevent, re.M)
        entry["driver"] = match.group(1) if match else ""
        sys_info[name] = entry

    servers = parse_resolv_conf(read("/etc/resolv.conf"))
    if servers and all(s in STUB_RESOLVERS for s in servers):
        upstream = parse_resolv_conf(read("/run/systemd/resolve/resolv.conf"))
        servers = upstream or servers
    kernel = runner.run(["uname", "-r"], timeout=5).stdout.strip()
    computer = {"hostname": read("/proc/sys/kernel/hostname").strip() or "localhost",
                "os": parse_os_release(read("/etc/os-release")), "build": kernel,
                "domain": "", "domain_joined": False, "user": runner.env_vars().get("USER", "")}
    raw = build_snapshot(addr, route4, route6, sys_info, parse_wireless_names(read("/proc/net/wireless")),
                         servers, computer)
    raw["errors"] = errors
    return raw
