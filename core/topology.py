"""Read-only local topology, neighbor and route summary helpers (Windows and Linux)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .anonymize import Anonymizer, collect_secrets
from .checks import link, linux
from .models import CheckResult, Layer, Status
from .netutil import normalize_mac
from .snapshot import Snapshot, as_list


@dataclass
class NeighborInfo:
    ip: str
    mac: str
    state: str = ""
    role: str = "LAN host"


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


def run_stage(ctx) -> list[CheckResult]:
    """Build a read-only Local Topology & Neighbor Map check from snapshot routes and neighbor cache."""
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
    raw_vlan = str(adapter.get("vlan") or "").strip()
    vlan = int(raw_vlan) if raw_vlan.isdigit() else 0
    neighbors = collect_neighbors(ctx.runner, adapter, gateway)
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
    ]
    for route in routes[:6]:
        details.append(f"Route {route['prefix']} -> {route['next_hop'] or 'on-link'} (metric {route['metric']})")
    for entry in neighbors[:20]:
        details.append(f"Neighbor {entry['ip']}  {entry['mac']}  [{entry['role']}, {entry['state']}]")

    facts = {
        "adapter": adapter_name,
        "local_ip": local_ip,
        "subnet": subnet,
        "gateway": gateway,
        "gateway_mac": gw_mac,
        "vlan": vlan,
        "routes": routes,
        "neighbors": neighbors,
        "platform": ctx.platform,
    }
    if not gateway:
        return [CheckResult(
            Status.INFO,
            f"Isolated segment on {adapter_name} (no default gateway); {len(neighbors)} ARP neighbor(s).",
            details=details,
            facts=facts,
            check_id="topology_map",
            title="Local Topology & Neighbor Map",
            layer=Layer.IP.value,
        )]
    return [CheckResult(
        Status.PASS,
        f"Gateway {gateway} via {adapter_name} ({subnet or 'local'}); "
        f"{len(neighbors)} ARP neighbor(s), {len(routes)} route(s).",
        details=details,
        facts=facts,
        check_id="topology_map",
        title="Local Topology & Neighbor Map",
        layer=Layer.IP.value,
    )]


def extract_topology(report=None, snapshot: Snapshot | None = None, anonymize: bool = False) -> TopologyData:
    """Build a GUI-ready topology snapshot from an existing ScanReport/Snapshot without running commands."""
    snap = report.snapshot if report is not None else snapshot
    if snap is None:
        return TopologyData(anonymized=anonymize)

    adapter = snap.active_adapter or {}
    raw_vlan = str(adapter.get("vlan") or "").strip()
    vlan = int(raw_vlan) if raw_vlan.isdigit() else 0
    hostname = str(snap.computer.get("hostname") or "This PC")
    adapter_name = str(adapter.get("name") or "")
    local_ip = snap.local_ip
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

    if report is not None:
        topo_res = report.get("topology_map")
        if topo_res:
            facts = topo_res.facts or {}
            gateway_mac = str(facts.get("gateway_mac") or "")
            if facts.get("routes"):
                routes = list(facts["routes"])
            for n in facts.get("neighbors", []):
                neighbors.append(NeighborInfo(
                    ip=str(n.get("ip") or ""),
                    mac=str(n.get("mac") or ""),
                    state=str(n.get("state") or "Reachable"),
                    role=str(n.get("role") or "LAN neighbor"),
                ))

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

    if not neighbors and gateway:
        neighbors.append(NeighborInfo(
            ip=gateway,
            mac=gateway_mac or "MAC pending",
            state="Gateway",
            role="Default gateway",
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
    )
    if anonymize:
        anon = _anonymizer_for(report, snap)
        data.hostname = anon.text(data.hostname) if data.hostname else "This PC"
        data.adapter = anon.text(data.adapter)
        data.local_ip = anon.text(data.local_ip)
        data.subnet = anon.text(data.subnet)
        data.gateway = anon.text(data.gateway)
        data.gateway_mac = anon.text(data.gateway_mac)
        data.dns_servers = [anon.text(s) for s in data.dns_servers]
        data.hops = [{**h, "ip": anon.text(h["ip"]) if h.get("ip") else None} for h in data.hops]
        data.neighbors = [
            NeighborInfo(ip=anon.text(n.ip), mac=anon.text(n.mac), state=n.state, role=n.role)
            for n in data.neighbors
        ]
        data.routes = [
            {**r, "prefix": anon.text(r["prefix"]), "next_hop": anon.text(r["next_hop"])}
            for r in data.routes
        ]
    return data


def _anonymizer_for(report, snap: Snapshot) -> Anonymizer:
    if report is not None:
        return Anonymizer(collect_secrets(report))
    anon = Anonymizer()
    if snap.computer.get("hostname"):
        anon.add_secret(snap.computer["hostname"], "HOST")
    if snap.computer.get("domain"):
        anon.add_secret(snap.computer["domain"], "DOMAIN")
    return anon


def format_topology_text(data: TopologyData) -> str:
    """Plain-text topology report suitable for clipboard copy."""
    lines = [
        f"NetGit Local Topology ({'anonymized' if data.anonymized else 'raw'})",
        f"Host      : {data.hostname or 'Unknown'}",
        f"Adapter   : {data.adapter or 'None'}" + (f" (VLAN {data.vlan})" if data.vlan else ""),
        f"Local IP  : {data.local_ip or 'None'}  |  Subnet: {data.subnet or 'None'}",
        f"Gateway   : {data.gateway or 'None'}" + (f" ({data.gateway_mac})" if data.gateway_mac else ""),
        f"DNS       : {', '.join(data.dns_servers) or 'None'}",
    ]
    if data.hops:
        lines.append("Route Hops:")
        for hop in data.hops:
            ms = f" ({hop['avg_ms']} ms)" if hop.get("avg_ms") is not None else ""
            lines.append(f"  {hop['hop']}. {hop.get('ip') or '*'}{ms}")
    if data.neighbors:
        lines.append("ARP Neighbors:")
        for n in data.neighbors:
            lines.append(f"  - {n.ip}  {n.mac}  [{n.role}, {n.state}]")
    return "\n".join(lines)
