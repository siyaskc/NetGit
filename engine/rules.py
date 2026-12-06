"""Expert-system rules.

Each rule reads structured facts from check results and may return a Diagnosis.
Rules are listed in causal order: lower-layer faults come first and declare, in
`explains`, which downstream symptoms they account for.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum

from core.models import Status


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Diagnosis:
    rule_id: str
    severity: Severity
    title: str
    cause: str                    # clause that completes "..., but <cause>."
    steps: list[str]
    evidence: list[str]           # check ids supporting the conclusion
    confidence: str = "High"
    fix_command: str = ""
    explains: set = field(default_factory=set)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name
        data["explains"] = sorted(self.explains)
        return data


class Facts:
    """Safe access to results; missing or skipped data reads as unknown (None)."""

    def __init__(self, results):
        self.results = {r.check_id: r for r in results}
        # every result is stamped with the platform it was measured on; older reports are Windows
        self.platform = next((r.facts["platform"] for r in results if r.facts.get("platform")), "Windows")

    @property
    def linux(self) -> bool:
        return self.platform == "Linux"

    def pick(self, windows, linux):
        """The Windows or Linux wording of a sentence, step list or command."""
        return linux if self.linux else windows

    def get(self, check_id: str, key: str, default=None):
        item = self.results.get(check_id)
        if item is None:
            return default
        value = item.facts.get(key)
        return default if value is None else value

    def status(self, check_id: str):
        item = self.results.get(check_id)
        return item.status if item else None

    def command(self, check_id: str) -> str:
        item = self.results.get(check_id)
        return item.fix_command if item else ""


NETWORK_CHECKS = {"link_speed", "mac_random", "arp", "vlan", "wifi", "apipa", "ip_config", "gateway",
                  "internet", "mtu", "tracert", "ipv6", "ports", "dns", "ntp"}
UPSTREAM = {"internet", "mtu", "tracert", "ipv6", "ports", "dns", "ntp"}


def link_down(f: Facts):
    state = f.get("adapter", "state")
    if state not in ("unplugged", "disabled", "disconnected", "no_adapter"):
        return None
    cause, steps = {
        "unplugged": ("the network cable is unplugged or the link is dead", [
            "Reseat the cable at the PC, wall socket and switch.",
            "Swap in a known-good patch cable.",
            "Try another switch port and confirm the link LED lights up.",
            "Check that the switch port is not shut down or error-disabled."]),
        "disabled": ("the network adapter is disabled", f.pick([
            "Enable the adapter in Network Connections (ncpa.cpl).",
            "If it disables itself again, check group policy, power management and the driver."], [
            "Bring the interface up (sudo ip link set <interface> up) or enable it in NetworkManager.",
            "If it goes down again, check rfkill, NetworkManager's settings, power management and the driver."])),
        "disconnected": ("no network adapter is connected", [
            "Turn off airplane mode and join the correct Wi-Fi network, or plug in a cable."]),
        "no_adapter": (f.pick("Windows", "Linux") + " does not detect a physical network adapter", f.pick([
            "Check Device Manager for a missing or failed NIC driver.",
            "Confirm the adapter is enabled in BIOS/UEFI."], [
            "Run lspci -nnk (or lsusb) and dmesg to see whether the NIC is detected and its driver loaded.",
            "Install any missing firmware package, then confirm the adapter is enabled in BIOS/UEFI."])),
    }[state]
    return Diagnosis("link_down", Severity.CRITICAL, "No network link", cause, steps, ["adapter"],
                     fix_command=f.command("adapter"),
                     explains=NETWORK_CHECKS | {"firewall"})


def dhcp_failure(f: Facts):
    if not f.get("apipa", "apipa"):
        return None
    if "Dhcp" in f.get("services", "stopped", []):
        cause = "the DHCP Client service is not running, so Windows assigned itself a 169.254.x.x address"
        steps = ["Start the DHCP Client service (set it to Automatic).", "Renew the lease with ipconfig /renew."]
        evidence, command = ["apipa", "services"], f.command("services") + "\nipconfig /renew"
        explains = UPSTREAM | {"gateway", "ip_config", "services"}
    else:
        cause = ("no DHCP server answered, so " + f.pick("Windows assigned itself", "this machine fell back to")
                 + " a 169.254.x.x (APIPA) address")
        steps = [f.pick("Run ipconfig /release then ipconfig /renew.",
                        "Renew the lease (sudo nmcli device reapply <interface>, or release and renew with dhclient)."),
                 "Check whether neighbouring PCs get addresses; if not, check the DHCP server and scope.",
                 "Verify the switch port VLAN and any DHCP relay (ip helper-address).",
                 "Check 802.1X/NAC and MAC filtering for this device."]
        evidence, command = ["apipa"], f.command("apipa")
        explains = UPSTREAM | {"gateway", "ip_config"}
    return Diagnosis("dhcp_failure", Severity.CRITICAL, "DHCP address assignment failed", cause, steps,
                     evidence, fix_command=command, explains=explains)


def ip_conflict(f: Facts):
    active = f.get("ip_conflict", "recent", 0) or f.get("ip_conflict", "duplicate_now", [])
    older = f.get("ip_conflict", "events", 0)
    if not active and not older:
        return None
    return Diagnosis(
        "ip_conflict", Severity.CRITICAL if active else Severity.MEDIUM, "IP address conflict",
        "another device is using the same IP address" if active
        else f.pick("Windows", "the system journal") + " logged IP address conflicts earlier this week",
        [f.pick("Identify the other device's MAC from the Event ID 4199 message.",
                "Identify the other device's MAC from the journal message (journalctl -g 'duplicate address')."),
         "Locate it in the switch MAC table or DHCP leases.",
         "Move static devices outside the DHCP pool or create reservations.",
         "Renew this PC's lease."],
        ["ip_conflict"], "High" if active else "Medium", f.command("ip_conflict"),
        {"arp"} if active else set())


def bad_ip_config(f: Facts):
    if f.status("ip_config") is not Status.FAIL or f.get("apipa", "apipa"):
        return None
    if not f.get("ip_config", "has_ip", False):
        cause = "the adapter has no usable IPv4 address"
    elif not f.get("ip_config", "gateway", ""):
        cause = "no default gateway is configured, so traffic cannot leave the local subnet"
    else:
        cause = "the default gateway lies outside this PC's subnet"
    return Diagnosis("bad_ip", Severity.CRITICAL, "Invalid IP configuration", cause,
                     ["Compare IP, mask, gateway and DNS with a working PC on the same network.",
                      "For DHCP clients, correct the scope options; for static clients, correct the entry.",
                      "Renew or reapply the configuration and scan again."],
                     ["ip_config"], fix_command=f.command("ip_config"), explains=UPSTREAM | {"gateway"})


def gateway_down(f: Facts):
    if f.get("gateway", "reachable") is not False or f.get("internet", "reachable") is not False:
        return None
    seen = bool(f.get("arp", "gateway_mac", ""))
    cause = ("the default gateway is not answering and the internet is unreachable"
             + (" (its MAC is in the ARP table, so it may be blocking ping or not routing)" if seen else ""))
    return Diagnosis("gateway_down", Severity.CRITICAL, "Default gateway unreachable", cause,
                     ["Check that the router/L3 switch is powered and healthy.",
                      "Verify this port is in the correct VLAN.",
                      "Confirm the gateway address matches a working PC.",
                      "Test from a neighbouring PC to decide whether the fault is local or network-wide."],
                     ["gateway", "internet"], "Medium" if seen else "High", f.command("gateway"),
                     UPSTREAM)


def upstream_down(f: Facts):
    if f.get("internet", "reachable") is not False or f.get("gateway", "reachable") is not True:
        return None
    last = f.get("tracert", "last_hop")
    where = f" (the route trace last got a reply from {last})" if last else ""
    return Diagnosis("upstream_down", Severity.CRITICAL, "Internet / WAN outage",
                     "traffic is not getting past the gateway to the internet" + where,
                     ["Check the router's WAN status and the ISP modem/ONT lights.",
                      "Confirm whether other PCs have lost internet too.",
                      "Check perimeter firewall rules and any block on this PC's IP.",
                      "Contact the ISP with the route trace."],
                     ["gateway", "internet", "tracert"], "High", f.pick("tracert -d 8.8.8.8", "traceroute -n 8.8.8.8"),
                     UPSTREAM)


def dns_failure(f: Facts):
    servers = f.get("dns", "servers")
    if servers is None or f.status("dns") not in (Status.FAIL, Status.WARN):
        return None
    if f.get("internet", "reachable") is False:
        return None
    system_ok, public_ok = f.get("dns", "system_ok", False), f.get("dns", "public_ok", False)
    joined = f.get("dns", "domain_joined", False)
    failed = [s["server"] for s in servers if not s["ok"]]
    caution = ("This PC is domain-joined: use only your domain DNS servers; public DNS breaks sign-in "
               "and shares." if joined else
               "To confirm, temporarily test with a known-good resolver such as 1.1.1.1.")
    steps = [f.pick("Test each configured server with nslookup.", "Test each configured server with dig @server name."),
             "Correct the DNS addresses on the adapter or in DHCP option 006.",
             "Check the DNS server service and any firewall rule for UDP/TCP 53.",
             caution, f.pick("Flush the cache with ipconfig /flushdns and scan again.",
                             "Flush the cache with sudo resolvectl flush-caches and scan again.")]
    if "Dnscache" in f.get("services", "stopped", []):
        cause, severity = "the DNS Client service is not running", Severity.CRITICAL
        steps = ["Start the DNS Client service, rebooting if Windows refuses to start it."] + steps[-1:]
    elif not servers:
        cause, severity = "no DNS server is configured on the active adapter", Severity.CRITICAL
    elif not system_ok and public_ok:
        cause = (f"DNS queries are failing due to a misconfigured or offline DNS server "
                 f"({', '.join(failed) or servers[0]['server']}), while a public resolver answers")
        severity = Severity.CRITICAL
    elif not system_ok:
        cause = "DNS is failing on both the configured and public servers, so port 53 may be blocked"
        severity = Severity.CRITICAL
    elif failed:
        primary = servers[0]["server"] in failed
        cause = (f"the {'primary' if primary else 'secondary'} DNS server ({', '.join(failed)}) "
                 "is not answering, which causes slow or intermittent name lookups")
        severity = Severity.HIGH if primary else Severity.MEDIUM
    else:
        return None
    return Diagnosis("dns_failure", severity, "DNS problem", cause, steps, ["dns", "internet"],
                     fix_command=f.command("dns"),
                     explains={"ports", "ntp"} if not system_ok else set())


def proxy_broken(f: Facts):
    if f.get("proxy", "reachable") is not False:
        return None
    return Diagnosis("proxy_broken", Severity.HIGH, "Unreachable proxy",
                     f"{f.pick('Windows is', 'this system is')} set to use a proxy ({f.get('proxy', 'server')}) "
                     "that is not responding, so browsers may fail even though the network works",
                     f.pick(["Open Settings > Network & Internet > Proxy.",
                             "If no proxy is required, turn it off; otherwise correct the address.",
                             "If it re-enables itself, check group policy and run a malware scan."],
                            ["Check the proxy variables (env | grep -i proxy), /etc/environment and your desktop's "
                             "network proxy settings.",
                             "If no proxy is required, unset it; otherwise correct the address.",
                             "If it keeps coming back, check shell profiles and system-wide settings, "
                             "and run a malware scan."]),
                     ["proxy"], fix_command=f.command("proxy"))


def hosts_hijack(f: Facts):
    suspicious = f.get("hosts", "suspicious", [])
    if not suspicious:
        return None
    return Diagnosis("hosts_override", Severity.HIGH, "hosts file overrides",
                     f"the hosts file redirects well-known domains such as {suspicious[0]['name']}",
                     ["Ask whether the entries were added deliberately.",
                      "If not, run a full security scan.",
                      "Back up the hosts file, then remove the unwanted lines."],
                     ["hosts"], "Medium", f.command("hosts"))


def dns_tampering(f: Facts):
    if not f.get("dns_integrity", "tampered", False):
        return None
    return Diagnosis("dns_tampering", Severity.HIGH, "DNS answers altered",
                     "DNS answers for well-known names are being altered, so traffic may be sent somewhere else",
                     ["Compare the configured DNS servers with what your network should hand out.",
                      "Check the router's DNS settings and scan this PC for DNS-changing malware.",
                      "Avoid signing in to sensitive services until the source is identified."],
                     ["dns_integrity"], fix_command=f.command("dns_integrity"))


def untrusted_https(f: Facts):
    bad = [r for r in f.results.values()
           if r.check_id.startswith("tls_") and r.status is Status.FAIL and r.facts.get("public_target")]
    if not bad:
        return None
    return Diagnosis("untrusted_https", Severity.HIGH, "HTTPS certificate failure on a public site",
                     f"a public website failed certificate validation ({bad[0].summary.rstrip('.')})",
                     ["Check this PC's date and time first.",
                      "Identify who issued the certificate (see the certificate result).",
                      "If inspection is company policy, deploy its CA certificate; if not, treat it as interception."],
                     [r.check_id for r in bad], fix_command=bad[0].fix_command)


def simple(rule_id, check_id, severity, title, cause_fn, steps, confidence="High"):
    """Rule for a self-contained finding. `steps` is a list, or {"Windows": [...], "Linux": [...]}."""
    def rule(f: Facts):
        cause = cause_fn(f)
        if not cause:
            return None
        chosen = steps[f.platform] if isinstance(steps, dict) else steps
        return Diagnosis(rule_id, severity, title, cause, chosen, [check_id], confidence, f.command(check_id))
    return rule


def _duplex(f):
    if f.status("link_speed") in (Status.WARN, Status.FAIL):
        mbps, half = f.get("link_speed", "mbps"), f.get("link_speed", "full_duplex") is False
        return f"the wired link is running at {mbps} Mbps{' half duplex' if half else ''}"


def _unstable(f):
    if f.get("gateway", "reachable") and f.status("gateway") in (Status.WARN, Status.FAIL):
        return (f"the local link to the gateway is unstable ({f.get('gateway', 'loss_pct', 0)}% loss, "
                f"{f.get('gateway', 'avg_ms')} ms)")


def _wifi(f):
    if f.status("wifi") in (Status.WARN, Status.FAIL):
        return f"the Wi-Fi connection is weak or on a crowded band (signal {f.get('wifi', 'signal')}%)"


def _public(f):
    if f.get("firewall", "public_on_lan"):
        return ("the network is classed as 'Public', so file sharing, printers and remote management "
                "may be blocked")


def _fw_off(f):
    # Linux workstations and servers often rely on a perimeter firewall, so the check reports INFO only
    if f.get("firewall", "disabled", []) and not f.linux:
        return "Windows Firewall is switched off for: " + ", ".join(f.get("firewall", "disabled"))


def _services(f):
    stopped = f.get("services", "stopped", [])
    if stopped:
        return (f.pick("required Windows services are not running (", "the network manager service is not running (")
                + ", ".join(stopped) + ")")


def _mtu(f):
    value = f.get("mtu", "mtu")
    if value is not None and value < 1500:
        return (f"the path MTU is reduced to about {value} bytes" if value
                else "large unfragmented packets are being dropped")


def _clock(f):
    offset = f.get("ntp", "offset_s")
    if offset is not None and abs(offset) > 5:
        return f"the PC clock is off by {abs(offset):.0f} seconds, which can break sign-in and HTTPS"


def pending_reboot(f: Facts):
    pending = f.get("uptime", "pending", False)
    long_uptime = f.get("uptime", "long_uptime", False)
    events = f.get("uptime", "tcpip_events", 0)
    if not (pending or long_uptime or events):
        return None
    devices = f.get("uptime", "network_devices", [])
    days = f.get("uptime", "uptime_days", 0)
    if devices:
        severity, cause = Severity.HIGH, f"a network device ({devices[0]}) is waiting for a restart to work properly"
    elif pending:
        severity = Severity.MEDIUM
        cause = (f"{f.pick('Windows is', 'this system is')} waiting for a restart "
                 f"({', '.join(f.get('uptime', 'reasons', []))})")
    elif events:
        severity = Severity.MEDIUM
        cause = f"Windows logged {events} TCP/IP port reuse or exhaustion error(s) this week"
    else:
        severity = Severity.LOW
        cause = f"this PC has not had a full restart for {days:.0f} days, which can leave stale network state"
    steps = [f.pick("Save open work and use Restart (not Shut down), then run the scan again.",
                    "Save open work and reboot, then run the scan again.")]
    if events:
        steps.append("If port errors return, find the process holding many connections with netstat -ano.")
    return Diagnosis("pending_reboot", severity, "Restart needed", cause, steps, ["uptime"],
                     "High" if devices or pending else "Medium", f.command("uptime"))


RULES = [
    link_down, dhcp_failure, ip_conflict, bad_ip_config, gateway_down, upstream_down, dns_failure,
    proxy_broken, hosts_hijack,
    dns_tampering, untrusted_https, pending_reboot,
    simple("services", "services", Severity.HIGH, "Stopped network services", _services,
           {"Windows": ["Review services.msc and start the listed services.", "Check what disabled them."],
            "Linux": ["Run systemctl status on the listed units and start them with systemctl start.",
                      "If this machine uses netplan, ifupdown or another manager, this finding can be ignored."]}),
    simple("link_speed", "link_speed", Severity.MEDIUM, "Slow or mismatched link", _duplex,
           ["Replace the patch cable (Cat5e or better).", "Set NIC and switch port to auto-negotiate.",
            "Check for a 100 Mbps phone or unmanaged switch in the path."]),
    simple("unstable_lan", "gateway", Severity.HIGH, "Unstable local connection", _unstable,
           ["Run Watch Mode to capture when drops occur.", "Check cabling, Wi-Fi interference and switch "
            "port errors.", "Update the network adapter driver."], "Medium"),
    simple("wifi", "wifi", Severity.MEDIUM, "Weak Wi-Fi", _wifi,
           ["Move closer to the access point.", "Prefer the 5 or 6 GHz network.",
            "Check channel congestion and access point placement."]),
    simple("public_profile", "firewall", Severity.MEDIUM, "Public network profile on a LAN", _public,
           ["Confirm this is a trusted office network.", "Change the network category to Private.",
            "Re-test sharing and printing."], "Medium"),
    simple("clock", "ntp", Severity.MEDIUM, "Clock skew", _clock,
           {"Windows": ["Resynchronise time with w32tm /resync.",
                        "Check the configured time source and CMOS battery."],
            "Linux": ["Enable time sync (sudo timedatectl set-ntp true) and step the clock (chronyc makestep).",
                      "Check the configured time source and CMOS battery."]}),
    simple("mtu", "mtu", Severity.LOW, "Reduced MTU", _mtu,
           ["If large pages, uploads or VPN stall, enable MSS clamping on the router.",
            "Otherwise no action is needed."], "Medium"),
    simple("firewall_off", "firewall", Severity.MEDIUM, "Firewall disabled", _fw_off,
           ["Confirm another firewall product is protecting this PC; otherwise re-enable Windows Firewall."]),
]
