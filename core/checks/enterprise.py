"""Layer 7 and enterprise checks: DNS, hosts file, clock, proxy and VPN."""
from __future__ import annotations

import ipaddress
import re

from ..models import Layer, Status
from ..netutil import is_valid_target, ps_quote
from ..snapshot import as_list
from .base import CheckSpec, Context, result

TEST_NAMES = ("www.microsoft.com", "www.google.com")
PUBLIC_DNS = "1.1.1.1"


def dns_script(servers: list[str]) -> str:
    server_list = ",".join(ps_quote(s) for s in servers)
    names = ",".join(ps_quote(n) for n in TEST_NAMES)
    return (
        f"$r=@(); foreach($s in @({server_list})) {{ $ok=$false; $err=''; foreach($n in @({names})) {{"
        "try { $null=Resolve-DnsName -Name $n -Server $s -Type A -DnsOnly -NoHostsFile -QuickTimeout "
        "-ErrorAction Stop; $ok=$true; break } catch { $err=$_.Exception.Message } };"
        "$r+=[pscustomobject]@{server=$s;ok=$ok;error=$err} };"
        "ConvertTo-Json -InputObject @{results=$r} -Depth 4 -Compress"
    )


def dns_resolution(ctx: Context):
    configured = [s for s in ctx.snapshot.dns_servers if is_valid_target(s)]
    query = configured[:3] + ([PUBLIC_DNS] if PUBLIC_DNS not in configured else [])
    replies = {r["server"]: r for r in as_list(ctx.runner.ps_json(dns_script(query), 45).get("results"))}
    system_ok = any(ctx.runner.resolve(name)[0] for name in TEST_NAMES)
    servers = [{"server": s, "ok": bool(replies.get(s, {}).get("ok")),
                "error": replies.get(s, {}).get("error", "")} for s in configured[:3]]
    public_ok = bool(replies.get(PUBLIC_DNS, {}).get("ok"))
    facts = {"servers": servers, "system_ok": system_ok, "public_ok": public_ok,
             "domain_joined": bool(ctx.snapshot.computer.get("domain_joined"))}
    details = [f"{s['server']}: {'answers' if s['ok'] else 'FAILED - ' + (s['error'] or 'no answer')}"
               for s in servers]
    details.append(f"Comparison resolver {PUBLIC_DNS}: {'answers' if public_ok else 'no answer'}")
    details.append(f"Windows system resolver: {'works' if system_ok else 'FAILED'}")
    command = "ipconfig /all\n" + "\n".join(f"nslookup {TEST_NAMES[0]} {s}" for s in configured[:2])
    if not configured:
        return result(Status.FAIL, "No DNS server is configured on the active adapter.", details=details,
                      facts=facts, fix_command="ipconfig /all",
                      recommendation="Set DNS through DHCP (option 006) or configure the correct server.")
    failed = [s["server"] for s in servers if not s["ok"]]
    if not system_ok:
        return result(Status.FAIL, "DNS resolution is failing.", details=details, facts=facts,
                      fix_command=command + "\nipconfig /flushdns",
                      recommendation="Verify the configured DNS server addresses and that they are online.")
    if failed:
        return result(Status.WARN, f"DNS server(s) not answering: {', '.join(failed)}.", details=details,
                      facts=facts, fix_command=command,
                      recommendation="Names still resolve, but expect delays. Repair or replace the failed server.")
    return result(Status.PASS, "DNS resolution works on all configured servers.", details=details, facts=facts)


SENSITIVE_DOMAINS = ("microsoft.com", "windowsupdate.com", "windows.com", "office.com", "office365.com",
                     "live.com", "google.com", "github.com", "kaspersky.com", "mcafee.com",
                     "norton.com", "avast.com", "bitdefender.com", "malwarebytes.com", "eset.com")


def parse_hosts(text: str) -> list[dict]:
    entries = []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) < 2:
            continue
        try:
            ipaddress.ip_address(parts[0].split("%")[0])
        except ValueError:
            continue
        for name in parts[1:]:
            if name.lower() not in ("localhost", "localhost.localdomain"):
                entries.append({"ip": parts[0], "name": name.lower().rstrip(".")})
    return entries


def hosts_file(ctx: Context):
    path = ctx.runner.hosts_path()
    entries = parse_hosts(ctx.runner.read_text(path))
    entries = [e for e in entries if not e["name"].endswith(".docker.internal")]
    suspicious = [e for e in entries
                  if any(e["name"] == d or e["name"].endswith("." + d) for d in SENSITIVE_DOMAINS)]
    facts = {"entries": entries[:50], "suspicious": suspicious[:50]}
    details = [f"{e['ip']}  {e['name']}" for e in (suspicious or entries)[:15]]
    command = r"notepad $env:SystemRoot\System32\drivers\etc\hosts"
    if suspicious:
        return result(Status.FAIL, f"hosts file overrides {len(suspicious)} well-known domain(s).",
                      details=details, facts=facts, fix_command=command,
                      recommendation="Confirm these are intentional. Unexpected entries can indicate malware; "
                                     "run a security scan before editing.")
    if entries:
        return result(Status.WARN, f"hosts file contains {len(entries)} custom entry(ies).", details=details,
                      facts=facts, fix_command=command,
                      recommendation="Remove stale entries; they override DNS silently.")
    return result(Status.PASS, "hosts file has no custom overrides.", facts=facts)


def parse_stripchart(output: str) -> list[float]:
    return [float(v.replace(",", ".")) for v in re.findall(r",\s*([+-]\d+[.,]\d+)s", output)]


def clock_skew(ctx: Context):
    server = ctx.options.ntp_server
    if not is_valid_target(server):
        return result(Status.SKIP, "Invalid NTP server name.")
    res = ctx.runner.run(["w32tm.exe", "/stripchart", f"/computer:{server}", "/samples:3", "/dataonly"],
                         timeout=25)
    offsets = parse_stripchart(res.stdout)
    if not offsets:
        return result(Status.SKIP, f"Could not query {server} (UDP 123 may be blocked).",
                      facts={"offset_s": None}, fix_command="w32tm /query /status")
    offset = sorted(offsets)[len(offsets) // 2]
    facts = {"offset_s": round(offset, 3), "server": server}
    summary = f"Clock offset {offset:+.2f} s against {server}."
    if abs(offset) <= 5:
        return result(Status.PASS, summary, facts=facts)
    status = Status.FAIL if abs(offset) >= 300 else Status.WARN
    return result(status, summary, facts=facts, fix_command="w32tm /resync /force",
                  recommendation="Clock skew over 5 minutes breaks Kerberos sign-in and TLS. Check the time "
                                 "source and CMOS battery.")


# Reads the signed-in user's hive: after UAC with another admin account, HKCU would be wrong.
PROXY_SCRIPT = (
    "$root='Registry::HKEY_CURRENT_USER'; try { $u=(Get-CimInstance Win32_ComputerSystem).UserName;"
    "if($u){ $sid=(New-Object System.Security.Principal.NTAccount($u)).Translate("
    "[System.Security.Principal.SecurityIdentifier]).Value;"
    "if(Test-Path ('Registry::HKEY_USERS\\' + $sid)){ $root='Registry::HKEY_USERS\\' + $sid } } } catch {};"
    "$p=Get-ItemProperty -Path ($root + '\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings') "
    "-ErrorAction Stop;"
    "ConvertTo-Json -InputObject @{enabled=[int]$p.ProxyEnable;server=('' + $p.ProxyServer);"
    "pac=('' + $p.AutoConfigURL)} -Compress"
)


def parse_proxy(value: str) -> tuple[str, int] | None:
    first = value.split(";")[0].strip()
    first = first.split("=", 1)[-1]
    first = re.sub(r"^\w+://", "", first).rstrip("/")
    host, sep, port = first.rpartition(":")
    if not sep:
        host, port = first, "80"
    host = host.strip("[]")
    if port.isdigit() and 0 < int(port) < 65536 and is_valid_target(host):
        return host, int(port)
    return None


def proxy(ctx: Context):
    data = ctx.runner.ps_json(PROXY_SCRIPT)
    enabled, server, pac = bool(data.get("enabled")), data.get("server", ""), data.get("pac", "")
    # never keep credentials embedded in proxy URLs
    server, pac = (re.sub(r"[^/=;@\s]+:[^/;@\s]+@", "", v) for v in (server, pac))
    facts = {"enabled": enabled and bool(server), "server": server, "pac": pac, "reachable": None}
    command = "netsh winhttp show proxy\nstart ms-settings:network-proxy"
    if facts["enabled"]:
        parsed = parse_proxy(server)
        if parsed:
            facts["reachable"] = ctx.runner.tcp_probe(parsed[0], parsed[1], 3) == "open"
        if facts["reachable"] is False:
            return result(Status.FAIL, f"Configured proxy {server} is not reachable.", facts=facts,
                          fix_command=command,
                          recommendation="Disable the stale proxy in Settings, or correct its address.")
        return result(Status.WARN, f"A manual proxy is enabled: {server}.", facts=facts, fix_command=command,
                      recommendation="Confirm it is the approved corporate proxy.")
    if pac:
        return result(Status.INFO, f"Automatic proxy script (PAC) in use: {pac}", facts=facts,
                      fix_command=command)
    return result(Status.PASS, "No manual proxy or PAC script configured.", facts=facts)


VPN_PATTERN = re.compile(
    r"vpn|tap-windows|wireguard|wintun|anyconnect|fortinet|fortissl|pangp|openvpn|tailscale|zerotier|"
    r"juniper|pulse secure|check point|sonicwall|nordlynx|cloudflare warp", re.IGNORECASE)
VPN_SCRIPT = (
    "$v=@(); foreach($all in @($false,$true)){ try { $v+=@(Get-VpnConnection -AllUserConnection:$all "
    "-ErrorAction Stop | Where-Object {('' + $_.ConnectionStatus) -eq 'Connected'} | "
    "ForEach-Object {$_.Name}) } catch {} };"
    "ConvertTo-Json -InputObject @{connected=$v} -Compress"
)


def vpn(ctx: Context):
    active = [a["name"] for a in ctx.snapshot.up_adapters()
              if VPN_PATTERN.search(f"{a['name']} {a['description']}")]
    try:
        active += as_list(ctx.runner.ps_json(VPN_SCRIPT).get("connected"))
    except Exception:
        pass  # adapter detection above still applies
    active = sorted(set(active))
    facts = {"active": active}
    if active:
        return result(Status.INFO, f"Active VPN/tunnel adapter(s): {', '.join(active)}.", facts=facts,
                      recommendation="VPNs change DNS, routes and MTU. Retest disconnected to isolate faults.",
                      fix_command="Get-VpnConnection\nroute print -4")
    return result(Status.PASS, "No active VPN adapter detected.", facts=facts)


CHECKS = [
    CheckSpec("dns", "DNS Resolution vs Raw IP", Layer.APP, dns_resolution),
    CheckSpec("hosts", "Windows hosts File", Layer.APP, hosts_file, needs_snapshot=False),
    CheckSpec("ntp", "NTP Clock Skew", Layer.APP, clock_skew, needs_snapshot=False),
    CheckSpec("proxy", "Registry Proxy Settings", Layer.APP, proxy, needs_snapshot=False),
    CheckSpec("vpn", "Active VPN Adapters", Layer.APP, vpn),
]
