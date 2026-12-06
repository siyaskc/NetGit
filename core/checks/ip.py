"""Layer 3 checks: addressing, DHCP, conflicts, IPv6, MTU, gateway and route."""
from __future__ import annotations

import shlex

from ..models import Layer, Status
from ..netutil import (in_same_subnet, is_apipa, parse_traceroute, parse_tracert, ping, ps_quote)
from ..snapshot import as_list
from .base import CheckSpec, Context, result

INTERNET_IPS = ("8.8.8.8", "1.1.1.1")


def apipa(ctx: Context):
    snap = ctx.snapshot
    adapter = snap.active_adapter
    candidates = [adapter] if adapter else [a for a in snap.up_adapters() if a.get("physical")]
    if not candidates:
        return result(Status.SKIP, "No connected adapter.")
    hits = []
    for item in candidates:
        addresses = [a["address"] for a in snap.addresses(item["index"])]
        if addresses and all(is_apipa(a) for a in addresses):
            hits.append((item["name"], addresses[0]))
    if hits:
        name, address = hits[0]
        return result(Status.FAIL, f"APIPA address {address} on '{name}': DHCP did not respond.",
                      facts={"apipa": True, "adapter": name},
                      recommendation="Check the cable/VLAN, the DHCP server and its scope, then renew the lease.",
                      fix_command=ctx.pick("ipconfig /release\nipconfig /renew",
                                           f"sudo nmcli device reapply {shlex.quote(name)}\n"
                                           f"# or: sudo dhclient -r {shlex.quote(name)} && sudo dhclient {shlex.quote(name)}"))
    return result(Status.PASS, "No APIPA (169.254.x.x) address on the active adapter.",
                  facts={"apipa": False})


def ip_config(ctx: Context):
    snap = ctx.snapshot
    adapter = snap.active_adapter
    if not adapter:
        return result(Status.SKIP, "No active adapter.")
    addresses = [a for a in snap.addresses(adapter["index"]) if not is_apipa(a["address"])]
    dhcp = snap.interface(adapter["index"]).get("dhcp") == "Enabled"
    gateway = snap.gateway
    facts = {"dhcp": dhcp, "gateway": gateway, "has_ip": bool(addresses),
             "dns_servers": snap.dns_servers, "gateway_in_subnet": None}
    if not addresses:
        return result(Status.FAIL, "No usable IPv4 address on the active adapter.", facts=facts,
                      recommendation="Renew the DHCP lease or verify the static configuration.",
                      fix_command=ctx.pick("ipconfig /all", "ip -4 addr show\nnmcli device show"))
    primary = addresses[0]
    facts.update(ip=primary["address"], prefix=primary["prefix"])
    mode = "DHCP" if dhcp else "Static"
    details = [f"Mode: {mode}", f"IPv4: {primary['address']}/{primary['prefix']}",
               f"Gateway: {gateway or 'none'}", f"DNS: {', '.join(snap.dns_servers) or 'none'}"]
    if not gateway:
        return result(Status.FAIL, "No default gateway configured.", details=details, facts=facts,
                      recommendation="Add the correct gateway, or fix the DHCP scope's router option (003).",
                      fix_command=ctx.pick("ipconfig /all\nroute print -4", "ip -4 route show\nnmcli device show"))
    facts["gateway_in_subnet"] = in_same_subnet(primary["address"], primary["prefix"], gateway)
    if not facts["gateway_in_subnet"]:
        return result(Status.FAIL, f"Gateway {gateway} is outside the subnet of "
                                   f"{primary['address']}/{primary['prefix']}.",
                      details=details, facts=facts,
                      recommendation=f"Correct the {mode} subnet mask or gateway.",
                      fix_command=ctx.pick(f"Get-NetIPConfiguration -InterfaceIndex {int(adapter['index'])}",
                                           f"ip -4 addr show dev {shlex.quote(adapter['name'])}\nip -4 route show"))
    if not dhcp:
        return result(Status.PASS, "Static IP configuration is consistent with its gateway.",
                      details=details + ["Confirm this static IP is reserved or outside the DHCP pool."],
                      facts=facts)
    return result(Status.PASS, "DHCP configuration is valid.", details=details, facts=facts)


def conflict_script(days: int) -> str:
    return (
        "$e=@(); try { $e=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Tcpip';Id=4199;"
        f"StartTime=(Get-Date).AddDays(-{int(days)})}} -MaxEvents 20 -ErrorAction Stop | ForEach-Object {{"
        "[pscustomobject]@{age_hours=[math]::Round(((Get-Date)-$_.TimeCreated).TotalHours,1);"
        "time=$_.TimeCreated.ToString('yyyy-MM-dd HH:mm');message=$_.Message}}) } "
        "catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } };"
        "ConvertTo-Json -InputObject @{events=$e} -Depth 4 -Compress"
    )


def conflict_result(ctx: Context, events: list, days: int, command: str, source: str):
    """Shared verdict for IP conflicts; `events` are dicts with age_hours, time and message."""
    duplicate_now = [a["address"] for a in ctx.snapshot.ip_addresses if a.get("state") == "Duplicate"]
    recent = [e for e in events if e.get("age_hours", 999) <= 24]
    facts = {"events": len(events), "recent": len(recent), "duplicate_now": duplicate_now}
    details = [f"{e['time']}: {' '.join(str(e.get('message', '')).split())}" for e in events[:5]]
    advice = ("Find the other device using this IP (check DHCP leases and switch MAC tables), "
              "reserve the address, then renew.")
    if duplicate_now or recent:
        return result(Status.FAIL, "Active or recent IP address conflict detected.", details=details,
                      facts=facts, recommendation=advice, fix_command=command)
    if events:
        return result(Status.WARN, f"{len(events)} IP conflict event(s) in the last {days} days.",
                      details=details, facts=facts, recommendation=advice, fix_command=command)
    return result(Status.PASS, f"No IP conflicts ({source}) in the last {days} days.", facts=facts)


def ip_conflict(ctx: Context):
    days = max(1, min(int(ctx.options.event_log_days), 90))
    events = as_list(ctx.runner.ps_json(conflict_script(days)).get("events"))
    return conflict_result(ctx, events, days,
                           "Get-WinEvent -FilterHashtable @{LogName='System';Id=4199} -MaxEvents 10 | Format-List",
                           "Event ID 4199")


def ipv6_health(ctx: Context):
    snap = ctx.snapshot
    adapter = snap.active_adapter
    if not adapter:
        return result(Status.SKIP, "No active adapter.")
    addresses = [a["address"] for a in snap.addresses(adapter["index"], "IPv6")]
    # 2000::/3 is the global unicast range
    global_v6 = [a for a in addresses if a[:1] in ("2", "3")]
    has_route = any(r.get("prefix") == "::/0" and r.get("index") == adapter["index"] for r in snap.routes)
    facts = {"global": bool(global_v6), "route": has_route, "broken": False}
    if not global_v6:
        return result(Status.INFO, "No global IPv6 address; this network is using IPv4.", facts=facts)
    reachable = has_route and any(
        ctx.runner.tcp_probe(host, 443, 3) == "open"
        for host in ("2606:4700:4700::1111", "2001:4860:4860::8888"))
    if reachable:
        return result(Status.PASS, "IPv6 internet connectivity works.", facts=facts)
    facts["broken"] = True
    return result(Status.WARN, "IPv6 is configured but cannot reach the internet.", facts=facts,
                  recommendation="Broken IPv6 can delay connections. Check router advertisements or the "
                                 "ISP's IPv6 service; ask the network team before disabling IPv6.",
                  fix_command=ctx.pick("ping -6 2606:4700:4700::1111\nGet-NetRoute -AddressFamily IPv6 "
                                       "-DestinationPrefix '::/0'", "ping -6 -c 4 2606:4700:4700::1111\nip -6 route show"))


def forwards_traffic(ctx: Context) -> bool:
    """TCP to a public IP proves routing works even where ICMP is filtered."""
    return any(ctx.runner.tcp_probe(ip, 443, 3) == "open" for ip in INTERNET_IPS)


def gateway_ping(ctx: Context):
    gateway = ctx.snapshot.gateway
    if not gateway:
        return result(Status.SKIP, "No default gateway to test.", facts={"reachable": None})
    stats = ping(ctx.runner, gateway, count=10)
    facts = {"reachable": stats.ok, **stats.to_dict()}
    command = ctx.pick(f"ping -n 20 {gateway}", f"ping -c 20 {gateway}")
    if not stats.ok:
        if forwards_traffic(ctx):
            # reachable stays unknown: the gateway is working but cannot be measured
            facts["reachable"] = None
            return result(Status.INFO, f"Gateway {gateway} ignores ping, but internet traffic gets through.",
                          facts=facts, fix_command=f"{command}\n{ctx.pick('arp -a', 'ip neigh show')} {gateway}")
        return result(Status.FAIL, f"Default gateway {gateway} did not answer ping.", facts=facts,
                      recommendation="Check VLAN assignment, switch port and router. Some gateways block ICMP.",
                      fix_command=f"{command}\n{ctx.pick('arp -a', 'ip neigh show')} {gateway}")
    summary = (f"Gateway {gateway}: {stats.avg} ms average, jitter {stats.jitter or 0} ms, "
               f"{stats.loss_pct}% loss.")
    if stats.loss_pct >= 30 or (stats.avg or 0) > 100:
        status = Status.FAIL
    elif stats.loss_pct > 0 or (stats.avg or 0) > 20 or (stats.jitter or 0) > 10:
        status = Status.WARN
    else:
        return result(Status.PASS, summary, facts=facts)
    return result(status, summary, facts=facts, fix_command=command,
                  recommendation="Unstable local link: check cabling or Wi-Fi interference, and use Watch Mode.")


def internet_ping(ctx: Context):
    """Raw IP reachability, independent of DNS."""
    pings = {ip: ping(ctx.runner, ip, count=4) for ip in INTERNET_IPS}
    details = [f"{ip}: {s.received}/{s.sent} replies, avg {s.avg or '-'} ms" for ip, s in pings.items()]
    facts = {"icmp": any(s.ok for s in pings.values()), "tcp": None,
             "pings": {ip: s.to_dict() for ip, s in pings.items()}}
    if facts["icmp"]:
        facts["reachable"] = True
        best = min((s for s in pings.values() if s.ok), key=lambda s: s.loss_pct)
        if best.loss_pct > 0 or (best.avg or 0) > 150:
            return result(Status.WARN, f"Internet reachable but unstable ({best.loss_pct}% loss, {best.avg} ms).",
                          details=details, facts=facts, fix_command=ctx.pick("ping -n 50 8.8.8.8", "ping -c 50 8.8.8.8"),
                          recommendation="Compare with gateway results to separate LAN from ISP problems.")
        return result(Status.PASS, "Raw IP connectivity to the internet works.", details=details, facts=facts)
    facts["tcp"] = any(ctx.runner.tcp_probe(ip, 443, 3) == "open" for ip in INTERNET_IPS)
    facts["reachable"] = facts["tcp"]
    if facts["tcp"]:
        return result(Status.WARN, "Ping is blocked, but TCP 443 to the internet works.", details=details,
                      facts=facts, recommendation="ICMP is likely filtered by a firewall. Connectivity is fine.",
                      fix_command=ctx.pick("Test-NetConnection 1.1.1.1 -Port 443", "nc -vz 1.1.1.1 443"))
    return result(Status.FAIL, "No raw IP connectivity to the internet (ping and TCP 443 failed).",
                  details=details, facts=facts, fix_command=ctx.pick("tracert -d 8.8.8.8", "traceroute -n 8.8.8.8"),
                  recommendation="Check the router's WAN link, ISP status and perimeter firewall.")


def mtu(ctx: Context):
    target = "8.8.8.8"
    command = ctx.pick(f"ping -f -l 1472 {target}", f"ping -M do -s 1472 -c 2 {target}")
    if ping(ctx.runner, target, count=2, size=1472, dont_fragment=True).ok:
        return result(Status.PASS, f"1500-byte MTU path works ({command.split(' ', 1)[0]} with a 1472-byte payload).",
                      facts={"mtu": 1500})
    if not ping(ctx.runner, target, count=2).ok:
        return result(Status.SKIP, "MTU test needs ping replies from the internet.", facts={"mtu": None})
    for size in (1464, 1452, 1432, 1392, 1372, 1252):
        if ping(ctx.runner, target, count=2, size=size, dont_fragment=True).ok:
            found = size + 28
            adapter = ctx.snapshot.active_adapter
            name = ps_quote(adapter["name"]) if adapter else "'Ethernet'"
            lname = shlex.quote(adapter["name"]) if adapter else "eth0"
            return result(Status.WARN, f"Path MTU is limited to about {found} bytes.", facts={"mtu": found},
                          recommendation="Common with PPPoE or VPN. If sites or VPN stall, set MSS clamping on "
                                         "the router (preferred) or lower the adapter MTU.",
                          fix_command=f"{command}\n" + ctx.pick(f"Get-NetIPInterface -InterfaceAlias {name}",
                                                                 f"ip link show {lname}"))
    return result(Status.FAIL, "Large unfragmented packets fail (MTU below 1280 or filtered).",
                  facts={"mtu": 0}, fix_command=command, recommendation="Check VPN/tunnel and router MTU.")


def run_trace(ctx: Context):
    """Five-hop trace to 8.8.8.8 with whichever tool the platform has."""
    if not ctx.linux:
        res = ctx.runner.run(["tracert.exe", "-4", "-d", "-h", "5", "-w", "1000", "8.8.8.8"], timeout=40)
        return res, parse_tracert(res.stdout)
    res = ctx.runner.run(["traceroute", "-4", "-n", "-m", "5", "-q", "1", "-w", "1", "8.8.8.8"], timeout=30)
    if res.error and "not installed" in res.error:
        res = ctx.runner.run(["tracepath", "-4", "-n", "-m", "5", "8.8.8.8"], timeout=30)
    return res, parse_traceroute(res.stdout)


def route_trace(ctx: Context):
    res, hops = run_trace(ctx)
    if not hops:
        return result(Status.SKIP, res.error or "tracert returned no hops.", facts={"hops": []})
    details = [f"Hop {h['hop']}: {h['ip'] or '*  (no reply)'}"
               + (f"  {h['avg_ms']} ms" if h["avg_ms"] is not None else "") for h in hops]
    replied = [h for h in hops if h["ip"]]
    facts = {"hops": hops, "last_hop": replied[-1]["ip"] if replied else None,
             "last_hop_number": replied[-1]["hop"] if replied else 0}
    command = ctx.pick("tracert -d 8.8.8.8", "traceroute -n 8.8.8.8")
    if not replied:
        if forwards_traffic(ctx):
            return result(Status.INFO, "Traceroute replies are filtered; internet traffic gets through.",
                          details=details, facts=facts, fix_command=command)
        return result(Status.WARN, "No router answered in the first 5 hops.", details=details, facts=facts,
                      fix_command=command, recommendation="Check gateway reachability and ICMP filtering.")
    if len(replied) == 1 and len(hops) > 1:
        return result(Status.WARN, f"Only {replied[0]['ip']} answered; later hops are silent.",
                      details=details, facts=facts, fix_command=command,
                      recommendation="If the internet is also down, the fault is beyond this hop. "
                                     "Otherwise routers are simply not answering traceroute.")
    return result(Status.PASS, f"Route traced; last reply at hop {facts['last_hop_number']}.",
                  details=details, facts=facts)


CHECKS = [
    CheckSpec("apipa", "APIPA Detection", Layer.IP, apipa),
    CheckSpec("ip_config", "DHCP / Static IP & Subnet", Layer.IP, ip_config),
    CheckSpec("ip_conflict", "IP Conflict (Event ID 4199)", Layer.IP, ip_conflict,
              linux_title="IP Address Conflict"),
    CheckSpec("gateway", "Default Gateway Ping & Jitter", Layer.IP, gateway_ping),
    CheckSpec("internet", "Raw Internet IP Reachability", Layer.IP, internet_ping, needs_snapshot=False),
    CheckSpec("mtu", "MTU Fragmentation", Layer.IP, mtu),
    CheckSpec("tracert", "5-Hop Route Trace", Layer.IP, route_trace, needs_snapshot=False),
    CheckSpec("ipv6", "IPv6 Health", Layer.IP, ipv6_health),
]
