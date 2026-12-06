"""Layer 4 / OS checks: firewall, services, outbound ports, uptime and pending restart."""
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
                      fix_command=ctx.pick(f"Test-NetConnection {first} -Port {blocked[0]}",
                                           f"nc -vz {first} {blocked[0]}"))
    if any(o["state"] == "dns_error" for o in outcomes.values()):
        return result(Status.WARN, "Some port targets did not resolve (DNS).", details=details, facts=facts)
    return result(Status.PASS, f"Outbound TCP works on tested port(s): {', '.join(map(str, tested))}.",
                  details=details, facts=facts)


# Read-only look at the places Windows records that a restart is still outstanding.
# TCP/IP events 4227 and 4231 record failed connections due to port reuse or exhaustion.
REBOOT_SCRIPT = (
    "$os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop;"
    "$up=((Get-Date)-$os.LastBootUpTime).TotalHours;"
    "$sm='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager';"
    "$cbs=Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending';"
    "$wu=Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired';"
    "$ren=@((Get-ItemProperty -Path $sm -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)."
    "PendingFileRenameOperations | Where-Object { $_ });"
    "$cn='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\ComputerName';"
    "$rename=(Get-ItemProperty ($cn + '\\ActiveComputerName')).ComputerName -ne "
    "(Get-ItemProperty ($cn + '\\ComputerName')).ComputerName;"
    "$nic=@(); $nicok=$true; try { $nic=@(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode=14' "
    "-ErrorAction Stop | Where-Object { $_.PNPClass -eq 'Net' } | ForEach-Object { '' + $_.Name }) } "
    "catch { $nicok=$false };"
    "$ev=0; try { $ev=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Tcpip';Id=4227,4231;"
    "StartTime=(Get-Date).AddDays(-7)} -MaxEvents 100 -ErrorAction Stop).Count } "
    "catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $ev=-1 } };"
    "ConvertTo-Json -InputObject @{uptime_hours=[math]::Round($up,1);servicing=$cbs;windows_update=$wu;"
    "computer_rename=[bool]$rename;file_renames=$ren.Count;"
    "driver_renames=@($ren | Where-Object { $_ -like '*\\drivers\\*.sys*' }).Count;"
    "network_devices=$nic;devices_checked=$nicok;tcpip_events=$ev} -Depth 3 -Compress"
)
LONG_UPTIME_DAYS = 14


def uptime_reboot(ctx: Context):
    data = ctx.runner.ps_json(REBOOT_SCRIPT)
    days = round(float(data["uptime_hours"]) / 24, 1)
    devices = [d for d in as_list(data.get("network_devices")) if d]
    reasons = []
    if devices:
        reasons.append(f"network device awaiting restart: {', '.join(devices)}")
    if data.get("windows_update"):
        reasons.append("Windows Update")
    if data.get("servicing"):
        reasons.append("component servicing")
    if data.get("computer_rename"):
        reasons.append("computer rename")
    events = int(data.get("tcpip_events") or 0)
    renames = int(data.get("file_renames") or 0)
    long_uptime = days >= LONG_UPTIME_DAYS
    facts = {"uptime_days": days, "pending": bool(reasons), "reasons": reasons,
             "network_devices": devices, "long_uptime": long_uptime, "tcpip_events": max(events, 0)}
    details = [f"Up for {days} days since the last full boot",
               f"Pending restart: {'; '.join(reasons) if reasons else 'none detected'}",
               f"TCP/IP port errors (events 4227/4231, 7 days): {events if events >= 0 else 'could not read'}"]
    if renames:
        # installers and antivirus queue these constantly, so on their own they prove little
        details.append(f"Queued file replacements: {renames} ({int(data.get('driver_renames') or 0)} driver files)")
    if not data.get("devices_checked", True):
        details.append("Network device restart state could not be read.")
    notes = []
    if reasons:
        notes.append("a restart is pending")
    if long_uptime:
        notes.append(f"uptime is {days:.0f} days")
    if events > 0:
        notes.append(f"{events} TCP/IP port error(s) were logged this week")
    if not notes:
        return result(Status.PASS, f"Uptime {days} days; no pending restart detected.", details=details,
                      facts=facts)
    summary = "; ".join(notes)
    return result(Status.FAIL if devices else Status.WARN, summary[0].upper() + summary[1:] + ".",
                  details=details, facts=facts, fix_command="shutdown /r /t 60",
                  recommendation="Save your work, then use Restart (not Shut down: Fast Startup keeps the "
                                 "kernel session alive). Rescan afterwards.")


CHECKS = [
    CheckSpec("firewall", "Windows Firewall Profile", Layer.OS, firewall, linux_title="Host Firewall"),
    CheckSpec("services", "Critical Windows Services", Layer.OS, services,
              linux_title="Critical Network Services"),
    CheckSpec("ports", "Outbound TCP Ports", Layer.OS, ports),
    CheckSpec("uptime", "System Uptime & Pending Reboot", Layer.OS, uptime_reboot,
              needs_snapshot=False),
]
