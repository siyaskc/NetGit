"""Layer 4 / OS checks: firewall profiles, services and outbound ports."""
from __future__ import annotations

from ..models import Layer, Status
from ..netutil import is_private_ipv4, is_valid_target
from ..snapshot import as_list
from .base import CheckSpec, Context, result, worst

FIREWALL_SCRIPT = (
    "$p=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {"
    "[pscustomobject]@{name=$_.Name;enabled=('' + $_.Enabled)}});"
    "ConvertTo-Json -InputObject @{profiles=$p} -Depth 4 -Compress"
)


def firewall(ctx: Context):
    snap = ctx.snapshot
    profiles = as_list(ctx.runner.ps_json(FIREWALL_SCRIPT).get("profiles"))
    disabled = [p["name"] for p in profiles if p.get("enabled") == "False"]
    details = [f"{p['name']} firewall: {'ON' if p.get('enabled') == 'True' else 'OFF'}" for p in profiles]
    public = []
    adapter = snap.active_adapter
    for item in snap.profiles:
        details.append(f"Network '{item.get('name')}': category {item.get('category')}")
        if (adapter and item.get("index") == adapter["index"] and item.get("category") == "Public"
                and is_private_ipv4(snap.local_ip)):
            public.append(item)
    joined = bool(snap.computer.get("domain_joined"))
    facts = {"disabled": disabled, "public_on_lan": bool(public), "domain_joined": joined}
    status, notes, advice, command = Status.PASS, [], [], []
    if public:
        status = Status.WARN
        notes.append("the active network is classed as 'Public', which blocks discovery and sharing")
        advice.append("On a trusted office LAN, change the category to Private"
                      + (" (on a domain PC, first check why the domain controller is not detected)" if joined else "")
                      + ". On untrusted Wi-Fi, Public is correct.")
        command.append(f"Set-NetConnectionProfile -InterfaceIndex {int(public[0]['index'])} "
                       "-NetworkCategory Private")
    if disabled:
        status = worst(status, Status.WARN)
        notes.append(f"firewall is OFF for: {', '.join(disabled)}")
        advice.append("Re-enable the firewall unless another security product replaces it.")
        command.append(f"Set-NetFirewallProfile -Profile {','.join(disabled)} -Enabled True")
    summary = ("Firewall: " + "; ".join(notes) + ".") if notes else "Firewall profiles look appropriate."
    return result(status, summary, details=details, facts=facts,
                  recommendation=" ".join(advice), fix_command="\n".join(command))


SERVICES = {"Dhcp": "DHCP Client", "Dnscache": "DNS Client", "NlaSvc": "Network Location Awareness",
            "LanmanWorkstation": "Workstation (file shares)", "dot3svc": "Wired AutoConfig (802.1X)"}
SERVICE_SCRIPT = (
    "$s=@(Get-Service -Name " + ",".join(f"'{n}'" for n in SERVICES) + " -ErrorAction SilentlyContinue |"
    " ForEach-Object {[pscustomobject]@{name=$_.Name;status=('' + $_.Status);start=('' + $_.StartType)}});"
    "ConvertTo-Json -InputObject @{services=$s} -Depth 4 -Compress"
)


def services(ctx: Context):
    found = {s["name"].lower(): s for s in as_list(ctx.runner.ps_json(SERVICE_SCRIPT).get("services"))}
    if not found:
        return result(Status.SKIP, "Service states could not be read.")
    adapter = ctx.snapshot.active_adapter
    uses_dhcp = not adapter or ctx.snapshot.interface(adapter["index"]).get("dhcp") != "Disabled"
    status, problems, details, commands = Status.PASS, [], [], []
    for name, label in SERVICES.items():
        svc = found.get(name.lower())
        if not svc:
            details.append(f"{label} ({name}): not found")
            continue
        running, start = svc["status"] == "Running", svc["start"]
        details.append(f"{label} ({name}): {svc['status']}, start type {start}")
        severity = None
        if running:
            continue
        if name == "dot3svc":
            continue  # only needed on 802.1X wired networks
        if name == "Dhcp":
            severity = Status.FAIL if uses_dhcp else Status.WARN
        elif name == "NlaSvc":
            # trigger-started on newer Windows builds, so 'Manual' + stopped is normal
            severity = Status.FAIL if start == "Disabled" else Status.WARN if start == "Automatic" else None
        else:
            severity = Status.FAIL
        if severity:
            status = worst(status, severity)
            problems.append(name)
            if start == "Disabled":
                commands.append(f"Set-Service -Name {name} -StartupType Automatic")
            commands.append(f"Start-Service -Name {name}")
    facts = {"stopped": problems}
    if problems:
        return result(status, f"Required service(s) not running: {', '.join(problems)}.", details=details,
                      facts=facts, fix_command="\n".join(commands),
                      recommendation="Start the service(s) and find out why they stopped (policy, tweak tool, malware).")
    return result(Status.PASS, "Critical network services are healthy.", details=details, facts=facts)


def port_targets(ctx: Context) -> list[tuple[int, str, str]]:
    dns = next(iter(ctx.snapshot.dns_servers), "")
    # In offices the internal DNS server is often a domain controller / file server.
    internal = dns if is_private_ipv4(dns) and dns != ctx.snapshot.gateway else ""
    smb = ctx.options.smb_host or (internal if ctx.snapshot.computer.get("domain_joined") else "")
    return [(53, dns or "1.1.1.1", "DNS"), (80, "www.msftconnecttest.com", "HTTP"),
            (443, "www.microsoft.com", "HTTPS"), (445, smb, "SMB file sharing"),
            (3389, ctx.options.rdp_host, "Remote Desktop")]


def ports(ctx: Context):
    details, blocked, tested = [], [], []
    outcomes = {}
    for port, host, label in port_targets(ctx):
        if not host:
            details.append(f"TCP {port} ({label}): not tested (no target host supplied)")
            continue
        if not is_valid_target(host):
            details.append(f"TCP {port} ({label}): not tested (invalid target)")
            continue
        state = ctx.runner.tcp_probe(host, port, 3)
        outcomes[str(port)] = {"host": host, "state": state}
        meaning = {"open": "open", "refused": "reachable, nothing listening",
                   "timeout": "no response (filtered or host down)", "unreachable": "unreachable",
                   "dns_error": "name did not resolve"}[state]
        details.append(f"TCP {port} ({label}) -> {host}: {meaning}")
        tested.append(port)
        if state in ("timeout", "unreachable"):
            blocked.append(port)
    facts = {"blocked": blocked, "tested": tested, "outcomes": outcomes}
    if not tested:
        return result(Status.SKIP, "No port targets could be tested.", details=details, facts=facts)
    if blocked:
        first = outcomes[str(blocked[0])]["host"]
        status = Status.FAIL if {80, 443} <= set(blocked) else Status.WARN
        return result(status, f"Outbound TCP failing on port(s): {', '.join(map(str, blocked))}.",
                      details=details, facts=facts,
                      recommendation="Check local and perimeter firewall rules and that the target is online.",
                      fix_command=f"Test-NetConnection {first} -Port {blocked[0]}")
    if any(o["state"] == "dns_error" for o in outcomes.values()):
        return result(Status.WARN, "Some port targets did not resolve (DNS).", details=details, facts=facts)
    return result(Status.PASS, f"Outbound TCP works on tested port(s): {', '.join(map(str, tested))}.",
                  details=details, facts=facts)


CHECKS = [
    CheckSpec("firewall", "Windows Firewall Profile", Layer.OS, firewall),
    CheckSpec("services", "Critical Windows Services", Layer.OS, services),
    CheckSpec("ports", "Outbound TCP Ports", Layer.OS, ports),
]
