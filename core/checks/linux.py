"""Linux implementations of the checks that read the operating system directly.

Everything here is read-only. Commands that need root degrade to INFO/SKIP with a clear note instead of
failing, so the scan works the same for a normal user and for root.
"""
from __future__ import annotations

import json
import re
import shlex

from ..models import Status
from ..netutil import is_valid_target
from ..snapshot import as_list
from .base import Context, result
from . import link, ip, enterprise

PROXY_VARS = ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
NETWORK_UNITS = (("NetworkManager", "NetworkManager", "network manager"),
                 ("systemd-networkd", "systemd-networkd", "network manager"),
                 ("systemd-resolved", "systemd-resolved", "DNS resolver"),
                 ("wpa_supplicant", "wpa_supplicant", "Wi-Fi authentication"))


# -- Layer 2 ------------------------------------------------------------------------------------------
def parse_neigh(text: str, index) -> list[dict]:
    try:
        rows = json.loads(text) if text.strip() else []
    except json.JSONDecodeError:
        return []
    out = []
    for row in rows:
        state = " ".join(row.get("state", [])) if isinstance(row.get("state"), list) else str(row.get("state", ""))
        if "FAILED" in state or "INCOMPLETE" in state or not row.get("lladdr"):
            continue
        out.append({"index": index, "ip": row.get("dst", ""), "mac": row["lladdr"], "state": state})
    return out


def arp(ctx: Context):
    adapter = ctx.snapshot.active_adapter
    if not adapter:
        return result(Status.SKIP, "No active adapter.")
    res = ctx.runner.run(["ip", "-j", "-4", "neigh", "show", "dev", adapter["name"]], timeout=10)
    if not res.ran or res.returncode != 0:
        return result(Status.SKIP, "The neighbour table could not be read.")
    return link.arp_result(ctx, adapter, parse_neigh(res.stdout, adapter["index"]))


def parse_nmcli_wifi(text: str) -> dict:
    """`nmcli -t -f IN-USE,SSID,CHAN,SIGNAL,FREQ dev wifi` — fields separated by ':' (escaped as '\\:')."""
    for line in text.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) >= 4 and parts[0].strip() == "*":
            ssid, chan, signal = parts[1].replace("\\:", ":"), parts[2], parts[3]
            freq = parts[4] if len(parts) > 4 else ""
            band = ""
            match = re.match(r"(\d+)", freq)
            if match:
                mhz = int(match.group(1))
                band = "2.4 GHz" if mhz < 3000 else "5 GHz" if mhz < 5900 else "6 GHz"
            return {"ssid": ssid, "radio": "", "band": band,
                    "signal": int(signal) if signal.isdigit() else None,
                    "channel": int(chan) if chan.isdigit() else None}
    return {"signal": None}


def parse_iw_link(text: str) -> dict:
    ssid = re.search(r"SSID:\s*(.+)", text)
    freq = re.search(r"freq:\s*(\d+)", text)
    dbm = re.search(r"signal:\s*(-?\d+)\s*dBm", text)
    if not dbm:
        return {"signal": None}
    mhz = int(freq.group(1)) if freq else 0
    return {"ssid": ssid.group(1).strip() if ssid else "", "radio": "",
            "band": "2.4 GHz" if 0 < mhz < 3000 else "5 GHz" if mhz < 5900 and mhz else "6 GHz" if mhz else "",
            "signal": max(0, min(100, 2 * (int(dbm.group(1)) + 100))), "channel": None}


def wifi(ctx: Context):
    adapter = ctx.snapshot.active_adapter
    if not adapter or not ctx.snapshot.is_wireless(adapter):
        return result(Status.INFO, "Not applicable: the active connection is not Wi-Fi.")
    res = ctx.runner.run(["nmcli", "-t", "-f", "IN-USE,SSID,CHAN,SIGNAL,FREQ", "dev", "wifi", "list",
                          "ifname", adapter["name"]], timeout=15)
    info = parse_nmcli_wifi(res.stdout) if res.ran and res.returncode == 0 else {"signal": None}
    if info.get("signal") is None:
        res = ctx.runner.run(["iw", "dev", adapter["name"], "link"], timeout=10)
        info = parse_iw_link(res.stdout) if res.ran else {"signal": None}
    return link.wifi_result(ctx, info)


# -- Layer 3 ------------------------------------------------------------------------------------------
CONFLICT_PATTERN = r"duplicate address|address conflict|conflicting address|ARP conflict"


def conflict(ctx: Context):
    days = max(1, min(int(ctx.options.event_log_days), 90))
    res = ctx.runner.run(["journalctl", "--no-pager", "-q", "-o", "short-iso", "--since", f"-{days}d",
                          "-g", CONFLICT_PATTERN], timeout=25)
    events, note = [], ""
    if res.ran and res.returncode == 0:
        for line in res.stdout.splitlines()[:20]:
            when, _, message = line.partition(" ")
            events.append({"age_hours": 999, "time": when[:16].replace("T", " "), "message": message})
    else:
        note = "journalctl was not readable (add your user to the 'adm' group or run as root)."
    outcome = ip.conflict_result(ctx, events, days, "journalctl -g 'duplicate address' --since -7d", "system journal")
    if note and outcome.status is Status.PASS:
        return result(Status.INFO, "No duplicate address on the interface now; the system journal was not readable.",
                      details=[note], facts=outcome.facts)
    if note:
        outcome.details = [*outcome.details, note]
    return outcome


# -- OS ----------------------------------------------------------------------------------------------
def _active(ctx: Context, unit: str) -> str:
    res = ctx.runner.run(["systemctl", "is-active", unit], timeout=8)
    return (res.stdout.strip() or ("unavailable" if not res.ran else "inactive")) if res.ran else "unavailable"


def firewall(ctx: Context):
    found = {unit: _active(ctx, unit) for unit in ("ufw", "firewalld", "nftables", "iptables")}
    if all(state == "unavailable" for state in found.values()):
        return result(Status.SKIP, "systemctl is not available, so the firewall service could not be checked.")
    running = [unit for unit, state in found.items() if state == "active"]
    details = [f"{unit}: {state}" for unit, state in found.items()]
    facts = {"disabled": [] if running else ["all"], "public_on_lan": False,
             "domain_joined": False, "active": running}
    if running:
        return result(Status.PASS, f"Host firewall service active: {', '.join(running)}.", details=details,
                      facts=facts)
    return result(Status.INFO, "No host firewall service (ufw, firewalld, nftables) is active.",
                  details=details + ["Rules loaded directly with iptables/nft are not visible without root."],
                  facts=facts,
                  recommendation="On a workstation, consider enabling ufw or firewalld. Servers behind a perimeter "
                                 "firewall may reasonably run without one.",
                  fix_command="systemctl status ufw firewalld nftables\nsudo nft list ruleset")


def services(ctx: Context):
    states = {unit: _active(ctx, unit) for unit, _, _ in NETWORK_UNITS}
    if all(state == "unavailable" for state in states.values()):
        return result(Status.SKIP, "systemctl is not available, so services could not be read.")
    details = [f"{label} ({unit}): {states[unit]}" for unit, label, _ in NETWORK_UNITS]
    managers = [unit for unit in ("NetworkManager", "systemd-networkd") if states[unit] == "active"]
    facts = {"stopped": []}
    if not managers and any(state != "unavailable" for state in states.values()):
        facts["stopped"] = ["NetworkManager"]
        return result(Status.WARN, "No network manager service (NetworkManager or systemd-networkd) is running.",
                      details=details, facts=facts,
                      recommendation="This is normal for servers using ifupdown or netplan renderers; otherwise "
                                     "start the service that manages your interfaces.",
                      fix_command="systemctl status NetworkManager systemd-networkd")
    return result(Status.PASS, f"Network management is handled by {', '.join(managers) or 'the system'}.",
                  details=details, facts=facts)


def uptime(ctx: Context):
    try:
        seconds = float(ctx.runner.read_text("/proc/uptime").split()[0])
    except (OSError, ValueError, IndexError):
        return result(Status.SKIP, "Uptime could not be read.")
    days = round(seconds / 86400, 1)
    reasons = []
    try:
        ctx.runner.read_text("/var/run/reboot-required")      # the file exists only when a reboot is due
        reasons.append("a package update needs a reboot")
    except OSError:
        pass
    packages = ""
    if reasons:
        try:
            packages = " ".join(ctx.runner.read_text("/var/run/reboot-required.pkgs").split()[:8])
        except OSError:
            pass
    long_uptime = days >= 14
    facts = {"uptime_days": days, "pending": bool(reasons), "reasons": reasons, "network_devices": [],
             "long_uptime": long_uptime, "tcpip_events": 0}
    details = [f"Up for {days} days since the last boot",
               f"Pending restart: {'; '.join(reasons) if reasons else 'none detected'}"]
    if packages:
        details.append(f"Packages: {packages}")
    notes = (["a restart is pending"] if reasons else []) + ([f"uptime is {days:.0f} days"] if long_uptime else [])
    if not notes:
        return result(Status.PASS, f"Uptime {days} days; no pending restart detected.", details=details, facts=facts)
    summary = "; ".join(notes)
    return result(Status.WARN, summary[0].upper() + summary[1:] + ".", details=details, facts=facts,
                  fix_command="sudo reboot",
                  recommendation="Save your work and reboot so kernel and driver updates take effect, then rescan.")


# -- Proxy ---------------------------------------------------------------------------------------------
def proxy_from_env(env: dict) -> tuple[str, str]:
    for key in PROXY_VARS:
        if env.get(key):
            return env[key], key
    return "", ""


def parse_gsettings_mode(text: str) -> str:
    return text.strip().strip("'")


def proxy(ctx: Context):
    server, source = proxy_from_env(ctx.runner.env_vars())
    pac = ""
    res = ctx.runner.run(["gsettings", "get", "org.gnome.system.proxy", "mode"], timeout=5)
    mode = parse_gsettings_mode(res.stdout) if res.ran and res.returncode == 0 else ""
    if mode == "manual" and not server:
        host = ctx.runner.run(["gsettings", "get", "org.gnome.system.proxy.http", "host"], timeout=5).stdout.strip("' \n")
        port = ctx.runner.run(["gsettings", "get", "org.gnome.system.proxy.http", "port"], timeout=5).stdout.strip()
        server = f"{host}:{port}" if host else ""
    elif mode == "auto":
        pac = ctx.runner.run(["gsettings", "get", "org.gnome.system.proxy", "autoconfig-url"],
                             timeout=5).stdout.strip("' \n")
    return enterprise.proxy_result(ctx, bool(server), server, pac or ("" if mode != "auto" else "(automatic)"),
                                   "env | grep -i proxy\ngsettings list-recursively org.gnome.system.proxy")


# -- registry ----------------------------------------------------------------------------------------
IMPLEMENTATIONS = {"arp": arp, "wifi": wifi, "ip_conflict": conflict, "firewall": firewall,
                   "services": services, "uptime": uptime, "proxy": proxy}
