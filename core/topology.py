"""Read-only local topology, netdiscover, hostname resolution and neighbor map helpers (Windows and Linux)."""
from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .anonymize import Anonymizer, collect_secrets
from .checks import link, linux
from .models import CheckResult, Layer, Status
from .netutil import is_apipa, normalize_mac
from .runner import linux_exe
from .snapshot import Snapshot, as_list


@dataclass
class NeighborInfo:
    ip: str
    mac: str
    state: str = ""
    role: str = "LAN host"
    device_kind: str = "endpoint"
    hostname: str = ""
    vendor: str = ""
    is_self: bool = False
    source: str = ""


@dataclass
class TopologyData:
    hostname: str = "This PC"
    adapter: str = ""
    local_ip: str = ""
    subnet: str = ""
    gateway: str = ""
    gateway_mac: str = ""
    vlan: int = 0
    dns_servers: list[str] = field(default_factory=list)
    hops: list[dict] = field(default_factory=list)
    neighbors: list[NeighborInfo] = field(default_factory=list)
    routes: list[dict] = field(default_factory=list)
    internet_ok: bool | None = None
    anonymized: bool = False
    device_info: dict = field(default_factory=dict)
    discovery_source: str = "neighbor_cache"
    self_mac: str = ""


_PRIVATE_V4_NETS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"))
_NETDISCOVER_LINE_RE = re.compile(
    r"^\s*((?:\d{1,3}\.){3}\d{1,3})\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s+(\d+)\s+(\d+)(?:\s+(.*))?$"
)


def parse_netdiscover_output(text: str, gateway: str = "", self_ip: str = "") -> list[dict]:
    """Parse parsable `netdiscover -P -N` stdout rows safely."""
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for raw in (text or "").splitlines():
        m = _NETDISCOVER_LINE_RE.match(raw)
        if not m:
            continue
        ip_str, raw_mac, _cnt, _len, extra = m.groups()
        try:
            ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        mac = normalize_mac(raw_mac)
        if not mac or mac in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF"):
            continue
        if int(mac[:2], 16) & 1:
            continue
        key = (ip_str, mac)
        if key in seen:
            continue
        seen.add(key)
        vendor = " ".join((extra or "").split())
        if vendor.lower() in ("unknown", "unknown vendor"):
            vendor = ""
        is_self = bool(self_ip and ip_str == self_ip)
        role = "This Device" if is_self else ("Default gateway" if gateway and ip_str == gateway else "Discovered peer")
        out.append({
            "ip": ip_str,
            "mac": mac,
            "state": "Active ARP",
            "role": role,
            "vendor": vendor,
            "hostname": "",
            "is_self": is_self,
            "source": "netdiscover",
        })
    return out


def _hosts_name_map(runner) -> dict[str, str]:
    """Read local static hosts file mappings cleanly without network I/O."""
    mapping: dict[str, str] = {}
    try:
        raw = runner.read_text(runner.hosts_path())
    except OSError:
        return mapping
    for line in (raw or "").splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) < 2:
            continue
        ip_part = parts[0].split("%")[0]
        try:
            ipaddress.IPv4Address(ip_part)
        except ValueError:
            continue
        for name in parts[1:]:
            low = name.strip().rstrip(".").lower()
            if low and low not in ("localhost", "localhost.localdomain") and not low.startswith("ip6-"):
                mapping.setdefault(ip_part, name.strip().rstrip("."))
                break
    return mapping


def _local_scan_cidr(local_ip: str, subnet: str) -> str:
    """Restrict netdiscover target to a private IPv4 subnet capped at /24."""
    try:
        net = ipaddress.IPv4Network(subnet, strict=False)
        if not any(net.subnet_of(priv) for priv in _PRIVATE_V4_NETS):
            return ""
        if is_apipa(local_ip):
            return ""
        if net.prefixlen < 24 and local_ip:
            net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
        return str(net)
    except ValueError:
        return ""


def resolve_peer_hostnames(
    ips: list[str],
    *,
    namer=None,
    hosts_map: dict[str, str] | None = None,
    timeout: float = 1.6,
) -> dict[str, str]:
    """Resolve hostnames for discovered IPs within a strict wall-clock budget."""
    resolved: dict[str, str] = {}
    hmap = hosts_map or {}
    pending: list[str] = []
    for ip in dict.fromkeys(str(x).strip() for x in ips if x):
        if ip in hmap:
            resolved[ip] = hmap[ip]
        else:
            pending.append(ip)
    if not pending or namer is None:
        return resolved

    pool = ThreadPoolExecutor(max_workers=min(8, len(pending)))
    futures = {pool.submit(namer, ip): ip for ip in pending[:64]}
    try:
        for fut, ip in list(futures.items()):
            remaining = max(0.05, timeout)
            try:
                name = fut.result(timeout=remaining)
            except Exception:
                name = ""
            if name and str(name).strip() and str(name).strip() != ip:
                resolved[ip] = str(name).strip().rstrip(".")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return resolved


def classify_device(
    hostname: str = "",
    os_name: str = "",
    adapter: str = "",
    role: str = "",
    vlan: int = 0,
    media_type: str = "",
) -> dict[str, str]:
    """Infer device class cleanly from hostname, OS, adapter, media, or neighbor role clues."""
    h = (hostname or "").lower()
    os_low = (os_name or "").lower()
    adp_low = f"{adapter or ''} {media_type or ''}".lower()
    role_low = (role or "").lower()

    if "gateway" in role_low or any(k in h for k in ("gw", "gateway", "router", "rtr", "mikrotik", "ubnt", "er-x", "asus", "netgear", "tplink", "openwrt")):
        return {"kind": "router", "label": "Router / Gateway", "icon": "router", "reason": "Default gateway or router naming pattern"}
    if any(k in h for k in ("fw", "firewall", "pfsense", "opnsense", "forti", "sophos", "palo", "sonicwall", "watchguard")):
        return {"kind": "firewall", "label": "Security Firewall", "icon": "firewall", "reason": "Firewall/security appliance hostname signature"}
    if any(k in h for k in ("sw-", "-sw", "switch", "cisco", "aruba", "procurve", "unifi-sw")) or "switch" in role_low:
        return {"kind": "switch", "label": "Network Switch", "icon": "switch", "reason": "Switch naming or VLAN infrastructure"}
    if any(k in h for k in ("ap-", "-ap", "accesspoint", "eap", "unifi-ap")):
        return {"kind": "ap", "label": "Wireless Access Point", "icon": "ap", "reason": "Access point hostname pattern"}
    if "server" in os_low or any(k in h for k in ("srv", "server", "nas", "dc0", "dc1", "dc-", "ad-", "sql", "db", "web", "app", "linux-host")):
        return {"kind": "server", "label": "Server / Infrastructure Host", "icon": "server", "reason": "Server OS or host naming convention"}
    if any(k in adp_low for k in ("hyper-v", "vmware", "virtualbox", "kvm", "proxmox")) or any(k in h for k in ("esxi", "proxmox", "hv-", "vm-")):
        return {"kind": "virtual", "label": "Virtual Machine / Hypervisor", "icon": "virtual", "reason": "Virtual NIC or hypervisor cue"}
    if any(k in adp_low for k in ("wi-fi", "wlan", "802.11", "wireless")) or any(k in h for k in ("laptop", "book", "nb-", "thinkpad", "macbook", "pad")):
        return {"kind": "laptop", "label": "Wireless Client / Laptop", "icon": "laptop", "reason": "Wireless adapter / portable workstation clue"}
    if hostname or os_name:
        return {"kind": "workstation", "label": "Workstation / PC", "icon": "workstation", "reason": "Desktop / managed endpoint operating system"}
    return {"kind": "endpoint", "label": "LAN Endpoint", "icon": "endpoint", "reason": "Standard network host"}


def collect_neighbors(runner, adapter: dict | None, gateway: str = "") -> list[dict]:
    """Read-only ARP/neighbor entries on the active adapter using existing allowlisted probes."""
    if not adapter:
        return []
    is_linux = getattr(runner, "platform", "Windows") == "Linux"
    if is_linux:
        res = runner.run(["ip", "-j", "-4", "neigh", "show", "dev", adapter["name"]], timeout=10)
        rows = linux.parse_neigh(res.stdout, adapter.get("index")) if res.ran and res.returncode == 0 else []
    else:
        rows = as_list(runner.ps_json(link.ARP_SCRIPT).get("neighbors"))

    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for entry in rows:
        if entry.get("index") != adapter.get("index"):
            continue
        state = str(entry.get("state") or "")
        if state in ("Unreachable", "Incomplete", "FAILED", "INCOMPLETE"):
            continue
        ip = str(entry.get("ip") or "").strip()
        mac = normalize_mac(entry.get("mac") or "")
        if not ip or not mac or mac in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF"):
            continue
        if int(mac[:2], 16) & 1:
            continue
        key = (ip, mac)
        if key in seen:
            continue
        seen.add(key)
        role = "Default gateway" if gateway and ip == gateway else "LAN neighbor"
        out.append({"ip": ip, "mac": mac, "state": state or "Reachable", "role": role})
    return out


def discover_peers(
    runner,
    snap: Snapshot,
    *,
    use_netdiscover: bool = True,
    resolve_names: bool = True,
) -> tuple[list[dict], str]:
    """Discover local peers via netdiscover (Linux when permitted) + ARP/neighbor cache + hostname lookup."""
    adapter = snap.active_adapter
    if not adapter:
        return [], "no_adapter"

    is_linux = getattr(runner, "platform", "Windows") == "Linux"
    self_ip = snap.local_ip or ""
    gateway = snap.gateway or ""
    subnet = snap.local_subnet or ""
    self_mac = normalize_mac(adapter.get("mac") or "")
    self_host = str(snap.computer.get("hostname") or "").strip()

    nd_rows: list[dict] = []
    sources: list[str] = []
    if use_netdiscover and is_linux and adapter.get("name"):
        cidr = _local_scan_cidr(self_ip, subnet)
        has_trusted_nd = bool(linux_exe("netdiscover")) or type(runner).__name__ != "Runner"
        if cidr and has_trusted_nd:
            res = runner.run(
                ["netdiscover", "-i", str(adapter["name"]), "-r", cidr, "-P", "-N", "-c", "1"],
                timeout=10,
            )
            if res.ran and res.stdout:
                nd_rows = parse_netdiscover_output(res.stdout, gateway=gateway, self_ip=self_ip)
                if nd_rows:
                    sources.append("netdiscover")

    arp_rows = collect_neighbors(runner, adapter, gateway)
    if arp_rows:
        sources.append("ip_neigh" if is_linux else "arp_cache")

    merged: dict[tuple[str, str], dict] = {}
    for row in (*nd_rows, *arp_rows):
        ip = str(row.get("ip") or "").strip()
        mac = normalize_mac(row.get("mac") or "")
        if not ip:
            continue
        k = (ip, mac)
        existing = merged.get(k)
        is_self = bool(self_ip and ip == self_ip) or bool(self_mac and mac == self_mac)
        if existing is None:
            merged[k] = {
                "ip": ip,
                "mac": mac,
                "state": str(row.get("state") or "Reachable"),
                "role": "This Device" if is_self else str(row.get("role") or "LAN neighbor"),
                "vendor": str(row.get("vendor") or ""),
                "hostname": self_host if is_self else str(row.get("hostname") or ""),
                "is_self": is_self,
                "source": str(row.get("source") or ("ip_neigh" if is_linux else "arp_cache")),
            }
        else:
            if not existing["vendor"] and row.get("vendor"):
                existing["vendor"] = str(row["vendor"])
            if row.get("source") == "netdiscover":
                existing["source"] = "netdiscover"

    if self_ip and not any(v.get("is_self") for v in merged.values()):
        merged[(self_ip, self_mac)] = {
            "ip": self_ip,
            "mac": self_mac or "Local Host",
            "state": "Local Host",
            "role": "This Device",
            "vendor": str(snap.computer.get("os") or osinfo.SYSTEM),
            "hostname": self_host,
            "is_self": True,
            "source": "local_host",
        }

    peers = list(merged.values())
    if resolve_names and peers:
        hosts_map = _hosts_name_map(runner)
        namer = getattr(runner, "reverse_name", None)
        names = resolve_peer_hostnames([p["ip"] for p in peers], namer=namer, hosts_map=hosts_map)
        for p in peers:
            if p["is_self"] and self_host:
                p["hostname"] = self_host
            elif not p.get("hostname") and p["ip"] in names:
                p["hostname"] = names[p["ip"]]

    for p in peers:
        if p["is_self"]:
            p["device_kind"] = classify_device(
                hostname=p.get("hostname") or self_host,
                os_name=str(snap.computer.get("os") or ""),
                adapter=str(adapter.get("name") or ""),
            )["kind"]
        else:
            hint = f"{p.get('hostname', '')} {p.get('vendor', '')} {p.get('role', '')}".strip()
            p["device_kind"] = classify_device(hostname=hint, role=str(p.get("role") or ""))["kind"]

    peers.sort(key=lambda item: (0 if item.get("is_self") else (1 if item.get("role") == "Default gateway" else 2), item["ip"]))
    source_label = " + ".join(dict.fromkeys(sources)) if sources else "neighbor_cache"
    return peers, source_label


def run_stage(ctx) -> list[CheckResult]:
    """Build a read-only Local Topology & Neighbor Map check from netdiscover/routes/neighbor cache and hostnames."""
    snap: Snapshot = ctx.snapshot
    adapter = snap.active_adapter
    if not adapter:
        return [CheckResult(
            Status.SKIP,
            "No active adapter to map local topology.",
            check_id="topology_map",
            title="Local Topology & Neighbor Map",
            layer=Layer.IP.value,
        )]

    adapter_name = str(adapter.get("name") or "")
    local_ip = snap.local_ip
    subnet = snap.local_subnet
    gateway = snap.gateway
    self_mac = normalize_mac(adapter.get("mac") or "")
    raw_vlan = str(adapter.get("vlan") or "").strip()
    vlan = int(raw_vlan) if raw_vlan.isdigit() else 0
    neighbors, discovery_source = discover_peers(ctx.runner, snap, use_netdiscover=True, resolve_names=True)
    gw_mac = next((n["mac"] for n in neighbors if n["ip"] == gateway), "")
    routes = [
        {
            "prefix": str(r.get("prefix") or ""),
            "next_hop": str(r.get("next_hop") or ""),
            "metric": r.get("metric", 0),
        }
        for r in snap.routes
        if r.get("index") == adapter.get("index")
    ]

    details = [
        f"Adapter: {adapter_name} ({local_ip or 'no IPv4'}, subnet {subnet or 'none'})",
        f"Default gateway: {gateway or 'none'}" + (f" ({gw_mac})" if gw_mac else ""),
        f"VLAN tag: {vlan if vlan else 'untagged'}",
        f"Discovery source: {discovery_source}",
    ]
    for route in routes[:6]:
        details.append(f"Route {route['prefix']} -> {route['next_hop'] or 'on-link'} (metric {route['metric']})")
    for entry in neighbors[:25]:
        host_tag = f"{entry['hostname']} " if entry.get("hostname") else ""
        vend_tag = f" ({entry['vendor']})" if entry.get("vendor") else ""
        details.append(f"Neighbor {host_tag}{entry['ip']}  {entry['mac']}{vend_tag}  [{entry['role']}, {entry['state']}]")

    sensitive = {str(n["hostname"]): "PEER-HOST" for n in neighbors if n.get("hostname") and not n.get("is_self")}
    facts = {
        "adapter": adapter_name,
        "local_ip": local_ip,
        "self_mac": self_mac,
        "subnet": subnet,
        "gateway": gateway,
        "gateway_mac": gw_mac,
        "vlan": vlan,
        "routes": routes,
        "neighbors": neighbors,
        "discovery_source": discovery_source,
        "sensitive": sensitive,
        "platform": ctx.platform,
    }
    if not gateway:
        return [CheckResult(
            Status.INFO,
            f"Isolated segment on {adapter_name} (no default gateway); {len(neighbors)} neighbor(s) via {discovery_source}.",
            details=details,
            facts=facts,
            check_id="topology_map",
            title="Local Topology & Neighbor Map",
            layer=Layer.IP.value,
        )]
    return [CheckResult(
        Status.PASS,
        f"Gateway {gateway} via {adapter_name} ({subnet or 'local'}); "
        f"{len(neighbors)} neighbor(s) ({discovery_source}), {len(routes)} route(s).",
        details=details,
        facts=facts,
        check_id="topology_map",
        title="Local Topology & Neighbor Map",
        layer=Layer.IP.value,
    )]


def extract_topology(
    report=None,
    snapshot: Snapshot | None = None,
    anonymize: bool = False,
    *,
    discovered_peers: list[dict] | None = None,
    discovery_source: str = "",
) -> TopologyData:
    """Build a GUI-ready topology snapshot from an existing ScanReport/Snapshot and optional live peer discovery."""
    snap = report.snapshot if report is not None else snapshot
    if snap is None:
        return TopologyData(anonymized=anonymize)

    adapter = snap.active_adapter or {}
    raw_vlan = str(adapter.get("vlan") or "").strip()
    vlan = int(raw_vlan) if raw_vlan.isdigit() else 0
    hostname = str(snap.computer.get("hostname") or "This PC")
    adapter_name = str(adapter.get("name") or "")
    local_ip = snap.local_ip
    self_mac = normalize_mac(adapter.get("mac") or "")
    subnet = snap.local_subnet
    gateway = snap.gateway
    dns_servers = list(snap.dns_servers)
    routes = [
        {"prefix": str(r.get("prefix") or ""), "next_hop": str(r.get("next_hop") or ""), "metric": r.get("metric", 0)}
        for r in snap.routes
        if not adapter or r.get("index") == adapter.get("index")
    ]

    gateway_mac = ""
    hops: list[dict] = []
    neighbors: list[NeighborInfo] = []
    internet_ok: bool | None = None
    src_label = discovery_source or "neighbor_cache"

    os_name = str(snap.computer.get("os") or "")
    media_type = str(adapter.get("media_type") or "")
    device_info = classify_device(
        hostname=hostname, os_name=os_name, adapter=adapter_name, vlan=vlan, media_type=media_type
    )

    def _to_neighbor_list(raw_rows: list[dict]) -> list[NeighborInfo]:
        items: list[NeighborInfo] = []
        for n in raw_rows:
            ip_val = str(n.get("ip") or "")
            mac_val = normalize_mac(n.get("mac") or "") or str(n.get("mac") or "")
            h_val = str(n.get("hostname") or "")
            v_val = str(n.get("vendor") or "")
            is_self = bool(n.get("is_self")) or bool(local_ip and ip_val == local_ip) or bool(self_mac and mac_val == self_mac)
            role_val = "This Device" if is_self else str(n.get("role") or "LAN neighbor")
            n_cls = classify_device(hostname=f"{h_val} {v_val} {role_val}".strip(), role=role_val)
            items.append(NeighborInfo(
                ip=ip_val,
                mac=mac_val,
                state=str(n.get("state") or "Reachable"),
                role=role_val,
                device_kind=str(n.get("device_kind") or (device_info["kind"] if is_self else n_cls["kind"])),
                hostname=hostname if is_self and not h_val else h_val,
                vendor=v_val,
                is_self=is_self,
                source=str(n.get("source") or src_label),
            ))
        return items

    if report is not None:
        topo_res = report.get("topology_map")
        if topo_res:
            facts = topo_res.facts or {}
            gateway_mac = str(facts.get("gateway_mac") or "")
            if facts.get("discovery_source") and not discovery_source:
                src_label = str(facts["discovery_source"])
            if facts.get("routes"):
                routes = list(facts["routes"])
            if facts.get("neighbors") and discovered_peers is None:
                neighbors = _to_neighbor_list(list(facts["neighbors"]))

        arp_res = report.get("arp")
        if arp_res and not gateway_mac:
            gateway_mac = str((arp_res.facts or {}).get("gateway_mac") or "")

        vlan_res = report.get("vlan")
        if vlan_res and (vlan_res.facts or {}).get("vlan"):
            vlan = int(vlan_res.facts["vlan"])

        trace_res = report.get("tracert")
        if trace_res:
            hops = [dict(h) for h in (trace_res.facts or {}).get("hops", [])]

        inet_res = report.get("internet")
        if inet_res and "reachable" in (inet_res.facts or {}):
            internet_ok = inet_res.facts.get("reachable")

    if discovered_peers is not None:
        neighbors = _to_neighbor_list(discovered_peers)
        if not gateway_mac and gateway:
            gateway_mac = next((n.mac for n in neighbors if n.ip == gateway and n.mac), "")

    if not neighbors and gateway:
        neighbors.append(NeighborInfo(
            ip=gateway,
            mac=gateway_mac or "MAC pending",
            state="Gateway",
            role="Default gateway",
            device_kind="router",
            source=src_label,
        ))

    data = TopologyData(
        hostname=hostname,
        adapter=adapter_name,
        local_ip=local_ip,
        subnet=subnet,
        gateway=gateway,
        gateway_mac=gateway_mac,
        vlan=vlan,
        dns_servers=dns_servers,
        hops=hops,
        neighbors=neighbors,
        routes=routes,
        internet_ok=internet_ok,
        anonymized=anonymize,
        device_info=device_info,
        discovery_source=src_label,
        self_mac=self_mac,
    )
    if anonymize:
        anon = _anonymizer_for(report, snap, neighbors)
        data.hostname = anon.text(data.hostname) if data.hostname else "This PC"
        data.adapter = anon.text(data.adapter)
        data.local_ip = anon.text(data.local_ip)
        data.self_mac = anon.text(data.self_mac)
        data.subnet = anon.text(data.subnet)
        data.gateway = anon.text(data.gateway)
        data.gateway_mac = anon.text(data.gateway_mac)
        data.dns_servers = [anon.text(s) for s in data.dns_servers]
        data.hops = [{**h, "ip": anon.text(h["ip"]) if h.get("ip") else None} for h in data.hops]
        data.neighbors = [
            NeighborInfo(
                ip=anon.text(n.ip),
                mac=anon.text(n.mac),
                state=n.state,
                role=n.role,
                device_kind=n.device_kind,
                hostname=anon.text(n.hostname) if n.hostname else "",
                vendor=n.vendor,
                is_self=n.is_self,
                source=n.source,
            )
            for n in data.neighbors
        ]
        data.routes = [
            {**r, "prefix": anon.text(r["prefix"]), "next_hop": anon.text(r["next_hop"])}
            for r in data.routes
        ]
    return data


def _anonymizer_for(report, snap: Snapshot, neighbors: list[NeighborInfo] = ()) -> Anonymizer:
    if report is not None:
        anon = Anonymizer(collect_secrets(report))
    else:
        anon = Anonymizer()
        if snap.computer.get("hostname"):
            anon.add_secret(snap.computer["hostname"], "HOST")
        if snap.computer.get("domain"):
            anon.add_secret(snap.computer["domain"], "DOMAIN")
    for n in neighbors:
        if n.hostname:
            anon.add_secret(n.hostname, "HOST" if n.is_self else "PEER-HOST")
    return anon


def format_topology_text(data: TopologyData) -> str:
    """Plain-text topology report suitable for clipboard copy."""
    lines = [
        f"NetGit Local Topology ({'anonymized' if data.anonymized else 'raw'})",
        f"This Device : {data.hostname or 'Unknown'}  ({data.local_ip or 'None'})",
        f"Adapter     : {data.adapter or 'None'}" + (f" (VLAN {data.vlan})" if data.vlan else ""),
        f"Subnet      : {data.subnet or 'None'}  |  Discovery: {data.discovery_source}",
        f"Gateway     : {data.gateway or 'None'}" + (f" ({data.gateway_mac})" if data.gateway_mac else ""),
        f"DNS         : {', '.join(data.dns_servers) or 'None'}",
    ]
    if data.hops:
        lines.append("Route Hops:")
        for hop in data.hops:
            ms = f" ({hop['avg_ms']} ms)" if hop.get("avg_ms") is not None else ""
            lines.append(f"  {hop['hop']}. {hop.get('ip') or '*'}{ms}")
    if data.neighbors:
        lines.append("Discovered Devices & Neighbors:")
        for n in data.neighbors:
            tag = "[THIS DEVICE] " if n.is_self else ""
            host_str = f"{n.hostname}  " if n.hostname else ""
            vend_str = f"  ({n.vendor})" if n.vendor else ""
            lines.append(f"  - {tag}{host_str}{n.ip}  {n.mac}{vend_str}  [{n.role}, {n.state}]")
    return "\n".join(lines)
