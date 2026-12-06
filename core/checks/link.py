"""Layer 1/2 checks: adapter, link, MAC, ARP, VLAN and Wi-Fi."""
from __future__ import annotations

import re
import shlex

from ..models import Layer, Status
from ..netutil import is_locally_administered, normalize_mac, ps_quote
from ..snapshot import as_list
from .base import CheckSpec, Context, result, worst


def adapter_status(ctx: Context):
    snap = ctx.snapshot
    physical = snap.physical_adapters()
    if not physical:
        if snap.up_adapters():
            return result(Status.INFO, "Only virtual network adapters were found.")
        return result(Status.FAIL, "No physical network adapter was detected.",
                      recommendation=ctx.pick("Check Device Manager, BIOS settings and the NIC driver.",
                                              "Check BIOS settings, the kernel driver and firmware for the NIC "
                                              "(dmesg shows driver errors)."),
                      fix_command=ctx.pick("devmgmt.msc", "ip -br link\nlspci -nnk | grep -iA3 net"),
                      facts={"state": "no_adapter"})
    details = [f"{a['name']} ({a['description']}): {a['status']}, {a.get('link_speed') or 'n/a'}"
               for a in physical]
    up = [a for a in physical if a["status"] == "Up"]
    wired_unplugged = [a["name"] for a in physical if not snap.is_wireless(a)
                       and (a["status"] == "Disconnected" or a.get("media_state") == "Disconnected")]
    disabled = [a["name"] for a in physical if a["status"] == "Disabled"]
    facts = {"up": [a["name"] for a in up], "unplugged": wired_unplugged, "disabled": disabled,
             "state": "up"}
    if up:
        active = snap.active_adapter or up[0]
        facts.update(active=active["name"], wireless=snap.is_wireless(active),
                     link_speed=active.get("link_speed", ""))
        kind = "Wi-Fi" if facts["wireless"] else "Ethernet"
        return result(Status.PASS, f"{kind} adapter '{active['name']}' is connected.",
                      details=details, facts=facts)
    if wired_unplugged:
        facts["state"] = "unplugged"
        return result(Status.FAIL, f"Network cable unplugged (MediaDisconnected): {', '.join(wired_unplugged)}.",
                      details=details, facts=facts,
                      recommendation="Reseat both cable ends, try a known-good cable and another switch port, "
                                     "and check the link LEDs.",
                      fix_command=ctx.pick(
                          "Get-NetAdapter -Physical | Format-Table Name,Status,MediaConnectionState,LinkSpeed",
                          "ip -br link\ncat /sys/class/net/" + wired_unplugged[0] + "/carrier"))
    if disabled:
        facts["state"] = "disabled"
        return result(Status.FAIL, f"Network adapter is disabled: {', '.join(disabled)}.",
                      details=details, facts=facts, recommendation="Enable the adapter.",
                      fix_command=ctx.pick(f"Enable-NetAdapter -Name {ps_quote(disabled[0])} -Confirm:$false",
                                           f"sudo ip link set {shlex.quote(disabled[0])} up"))
    facts["state"] = "disconnected"
    return result(Status.FAIL, "No network adapter is connected.", details=details, facts=facts,
                  recommendation="Connect to Wi-Fi or plug in a network cable; check airplane mode.",
                  fix_command=ctx.pick("ncpa.cpl", "nmcli device status\nrfkill list"))


def link_speed(ctx: Context):
    snap = ctx.snapshot
    adapter = snap.active_adapter
    if not adapter:
        return result(Status.SKIP, "No active adapter to measure.")
    mbps = (adapter.get("speed_bps") or 0) / 1_000_000
    facts = {"mbps": round(mbps), "full_duplex": adapter.get("full_duplex"),
             "wireless": snap.is_wireless(adapter)}
    if snap.is_wireless(adapter):
        return result(Status.INFO, f"Wireless link rate {adapter.get('link_speed')} (varies with signal).",
                      facts=facts)
    if mbps <= 0:
        return result(Status.SKIP, "Link speed was not reported by the driver.", facts=facts)
    command = ctx.pick(f"Get-NetAdapterAdvancedProperty -Name {ps_quote(adapter['name'])} "
                       "-RegistryKeyword '*SpeedDuplex'", f"ethtool {shlex.quote(adapter['name'])}")
    if adapter.get("full_duplex") is False:
        return result(Status.FAIL, f"Half-duplex link at {mbps:.0f} Mbps: likely duplex mismatch.",
                      facts=facts, fix_command=command,
                      recommendation="Set both the NIC and the switch port to Auto Negotiation.")
    if mbps < 1000:
        status = Status.FAIL if mbps <= 10 else Status.WARN
        return result(status, f"Wired link negotiated at only {mbps:.0f} Mbps.", facts=facts,
                      fix_command=command,
                      recommendation="Expected 1 Gbps on modern hardware. Check for a damaged or Cat5 cable, "
                                     "a 100 Mbps switch port or IP phone, or a forced speed setting.")
    return result(Status.PASS, f"Link speed {adapter.get('link_speed')}, full duplex.", facts=facts)


def mac_randomization(ctx: Context):
    adapter = ctx.snapshot.active_adapter
    if not adapter:
        return result(Status.SKIP, "No active adapter.")
    mac = normalize_mac(adapter.get("mac", ""))
    if not mac:
        return result(Status.SKIP, "Adapter did not report a MAC address.")
    randomized = bool(adapter.get("physical")) and is_locally_administered(mac)
    facts = {"randomized": randomized, "mac": mac}
    if randomized:
        wireless = ctx.snapshot.is_wireless(adapter)
        return result(Status.WARN, f"Adapter uses a randomised or manually set MAC ({mac}).", facts=facts,
                      recommendation=(ctx.pick("Turn off 'Random hardware addresses' for this Wi-Fi network",
                                               "Set the connection's cloned MAC to 'permanent' in NetworkManager")
                                      if wireless else "Check the adapter's MAC address override")
                      + " if the office uses MAC filtering, DHCP reservations or NAC.",
                      fix_command=ctx.pick("start ms-settings:network-wifi" if wireless else "ncpa.cpl",
                                           f"ip link show {shlex.quote(adapter['name'])}"))
    return result(Status.PASS, f"MAC address {mac} is a globally assigned hardware address.", facts=facts)


ARP_SCRIPT = (
    "$n=@(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object {"
    "[pscustomobject]@{index=$_.InterfaceIndex;ip=$_.IPAddress;mac=$_.LinkLayerAddress;state=('' + $_.State)}});"
    "ConvertTo-Json -InputObject @{neighbors=$n} -Depth 4 -Compress"
)


def arp_duplicates(ctx: Context):
    adapter = ctx.snapshot.active_adapter
    if not adapter:
        return result(Status.SKIP, "No active adapter.")
    return arp_result(ctx, adapter, as_list(ctx.runner.ps_json(ARP_SCRIPT).get("neighbors")))


def arp_result(ctx: Context, adapter: dict, neighbors: list):
    """Verdict on a neighbour table: entries are dicts with index, ip, mac and state."""
    table: dict[str, set] = {}
    gateway, gateway_mac = ctx.snapshot.gateway, ""
    for entry in neighbors:
        mac = normalize_mac(entry.get("mac", ""))
        ip = entry.get("ip", "")
        if entry.get("index") != adapter.get("index") or entry.get("state") in ("Unreachable", "Incomplete"):
            continue
        # skip empty, broadcast and multicast MAC addresses
        if not mac or mac in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF") or int(mac[:2], 16) & 1:
            continue
        table.setdefault(mac, set()).add(ip)
        if ip == gateway:
            gateway_mac = mac
    duplicates = {mac: sorted(ips) for mac, ips in table.items() if len(ips) > 1}
    facts = {"duplicates": duplicates, "gateway_mac": gateway_mac,
             "gateway_shared": gateway_mac in duplicates}
    if duplicates:
        details = [f"{mac} answers for {', '.join(ips)}" for mac, ips in duplicates.items()]
        note = " including the default gateway" if facts["gateway_shared"] else ""
        return result(Status.WARN, f"One MAC address answers for multiple IPs{note}.", details=details,
                      facts=facts, fix_command=ctx.pick("arp -a", "ip neigh show"),
                      recommendation="This can be legitimate (proxy ARP, multi-IP server or router). If not "
                                     "expected, check switch MAC tables for an IP conflict or ARP spoofing.")
    return result(Status.PASS, "No duplicate MAC addresses in the ARP table.", facts=facts)


def vlan_id(ctx: Context):
    adapter = ctx.snapshot.active_adapter
    if not adapter:
        return result(Status.SKIP, "No active adapter.")
    raw = str(adapter.get("vlan") or "").strip()
    vlan = int(raw) if raw.isdigit() else 0
    facts = {"vlan": vlan}
    if vlan:
        return result(Status.INFO, f"Adapter tags traffic with VLAN ID {vlan}.", facts=facts,
                      recommendation="Confirm the switch port expects this tag. Normal access ports need none.",
                      fix_command=ctx.pick(f"Get-NetAdapterAdvancedProperty -Name {ps_quote(adapter['name'])} "
                                           "-RegistryKeyword 'VlanID'", "ip -d link show"))
    return result(Status.PASS, "No VLAN tag configured on the adapter (untagged).", facts=facts)


def parse_wlan(output: str) -> dict:
    fields: dict[str, str] = {}
    for line in output.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields.setdefault(key.strip().lower(), value.strip())
    info: dict = {"ssid": fields.get("ssid", ""), "radio": fields.get("radio type", ""),
                  "band": fields.get("band", ""), "signal": None, "channel": None}
    for value in fields.values():
        match = re.fullmatch(r"(\d{1,3})\s*%", value)
        if match:
            info["signal"] = int(match.group(1))
            break
    for key in ("channel", "kanal", "canal"):
        if fields.get(key, "").isdigit():
            info["channel"] = int(fields[key])
            break
    if not info["band"] and info["channel"]:
        info["band"] = "2.4 GHz" if info["channel"] <= 14 else "5/6 GHz"
    return info


def wifi_signal(ctx: Context):
    adapter = ctx.snapshot.active_adapter
    if not adapter or not ctx.snapshot.is_wireless(adapter):
        return result(Status.INFO, "Not applicable: the active connection is not Wi-Fi.")
    res = ctx.runner.run(["netsh.exe", "wlan", "show", "interfaces"], timeout=15)
    info = parse_wlan(res.stdout) if res.ran else {"signal": None}
    return wifi_result(ctx, info)


def wifi_result(ctx: Context, info: dict):
    if info.get("signal") is None:
        return result(Status.SKIP, ctx.pick("Wi-Fi details unavailable (Windows may require Location permission).",
                                            "Wi-Fi details unavailable (nmcli or iw is missing or reported nothing)."),
                      fix_command=ctx.pick("netsh wlan show interfaces", "nmcli -f IN-USE,SSID,CHAN,SIGNAL dev wifi"),
                      recommendation=ctx.pick("Enable Location services, then scan again.",
                                              "Install NetworkManager or iw, then scan again."))
    signal, band = info["signal"], info.get("band", "")
    summary = f"Signal {signal}% on {band or 'unknown band'}, SSID '{info.get('ssid')}'."
    details = [f"Radio: {info.get('radio') or 'n/a'}", f"Channel: {info.get('channel') or 'n/a'}"]
    status = Status.FAIL if signal < 35 else Status.WARN if signal < 60 else Status.PASS
    if band.startswith("2.4"):
        status = worst(status, Status.WARN) if signal < 75 else status
        details.append("2.4 GHz is more prone to interference than 5/6 GHz.")
    advice = "" if status is Status.PASS else "Move closer to the access point or connect on 5/6 GHz."
    return result(status, summary, details=details, facts=info, recommendation=advice,
                  fix_command=ctx.pick("netsh wlan show networks mode=bssid", "nmcli dev wifi list") if advice else "")


CHECKS = [
    CheckSpec("adapter", "Adapter & Cable Status", Layer.LINK, adapter_status),
    CheckSpec("link_speed", "Link Speed & Duplex", Layer.LINK, link_speed),
    CheckSpec("mac_random", "MAC Randomization", Layer.LINK, mac_randomization),
    CheckSpec("arp", "ARP Duplicate MAC Detection", Layer.LINK, arp_duplicates),
    CheckSpec("vlan", "VLAN ID", Layer.LINK, vlan_id),
    CheckSpec("wifi", "Wi-Fi Signal & Band", Layer.LINK, wifi_signal),
]
