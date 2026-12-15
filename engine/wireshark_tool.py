"""Wireshark integration: timed capture with dumpcap, analysis with tshark.

NetGit does not bundle Wireshark or Npcap. It runs a copy the engineer installed.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from core.models import CheckResult, Status
from core.runner import CREATE_NO_WINDOW, IS_WINDOWS

from .external import first_file, first_trusted_file, program_files, under_program_files

DOWNLOAD_URL = "https://www.wireshark.org/download.html"
INSTALL_COMMAND = ("winget install --id WiresharkFoundation.Wireshark -e" if IS_WINDOWS
                   else "sudo apt install tshark     # or your distribution's package manager")
MAX_CAPTURE_KB = 50_000
MAX_PACKETS = 200_000
KEEP_CAPTURES = 10
DURATIONS = (10, 30, 60)
LAYER = "Packet capture"


@dataclass(frozen=True)
class Filter:
    key: str
    label: str
    capture: str          # BPF capture filter; empty captures everything
    hint: str


FILTERS = {f.key: f for f in (
    Filter("all", "All Traffic", "", "Captures everything this adapter sends or receives."),
    Filter("dns", "DNS Errors", "port 53", "Open a few websites while capturing."),
    Filter("dhcp", "DHCP Handshake", "udp port 67 or udp port 68",
           "A handshake only appears on renewal: run 'ipconfig /renew' while capturing."),
    Filter("arp", "ARP / Broadcasts", "arp or broadcast or multicast",
           "Shows ARP activity, broadcast noise and duplicate IP claims."),
    Filter("tcp", "TCP Retransmissions", "tcp", "Start a download or open the slow application."),
)}


# -- detection ---------------------------------------------------------------
def candidate_folders() -> list[Path]:
    """Administrator-controlled locations only: safe even when NetGit is elevated."""
    if not IS_WINDOWS:
        return [Path("/usr/bin"), Path("/usr/local/bin"), Path("/snap/bin")]
    folders: list[Path] = []
    try:
        import winreg
        key_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            exe = winreg.QueryValueEx(key, "")[0].strip('"')
            if under_program_files(os.path.dirname(exe)):
                folders.append(Path(exe).parent)
    except (ImportError, OSError):
        pass
    folders += [Path(base) / "Wireshark" for base in program_files()]
    return folders


@dataclass
class Tools:
    tshark: str
    dumpcap: str
    gui: str = ""


def find_tools(folders: list[Path] | None = None) -> Tools | None:
    suffix = ".exe" if IS_WINDOWS else ""
    pick = first_file if (IS_WINDOWS or folders is not None) else first_trusted_file
    for folder in candidate_folders() if folders is None else folders:
        tshark = pick([Path(folder) / f"tshark{suffix}"])
        dumpcap = pick([Path(folder) / f"dumpcap{suffix}"])
        if tshark and dumpcap:
            gui = first_file([Path(folder) / "Wireshark.exe", Path(folder) / "wireshark"])
            return Tools(tshark, dumpcap, gui or "")
    return None


def _hidden() -> dict:
    return {"creationflags": CREATE_NO_WINDOW} if sys.platform == "win32" else {}


_INTERFACE = re.compile(r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$")


@dataclass
class Interface:
    device: str
    name: str


def parse_interfaces(output: str) -> list[Interface]:
    found = []
    for line in output.splitlines():
        match = _INTERFACE.match(line)
        if match:
            device = match.group(2)
            # external capture helpers (USB, SSH, random packets) are not network adapters
            if re.search(r"(?i)usbpcap|^ciscodump|^sshdump|^udpdump|^randpkt|^etwdump|^wifidump", device):
                continue
            found.append(Interface(device, match.group(3) or device))
    return found


def list_interfaces(tools: Tools, run=subprocess.run) -> list[Interface]:
    try:
        proc = run([tools.tshark, "-D"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                   timeout=30, stdin=subprocess.DEVNULL, **_hidden())
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Could not list capture interfaces: {exc}") from exc
    interfaces = parse_interfaces(proc.stdout)
    if not interfaces:
        reason = (proc.stderr.strip().splitlines() or ["none reported"])[-1]
        hint = ("Check that Npcap is installed." if IS_WINDOWS else
                "Run as root or join the wireshark group so your user may capture packets.")
        raise RuntimeError(f"No capture interfaces ({reason}). {hint}")
    return interfaces


# -- capture -----------------------------------------------------------------
def capture_folder() -> Path:
    if IS_WINDOWS:
        return Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "NetGit" / "captures"
    state = os.environ.get("XDG_STATE_HOME", "")
    base = Path(state) if state and os.path.isabs(state) else Path.home() / ".local" / "state"
    return base / "NetGit" / "captures"           # private to the user: /tmp is shared and guessable


def _require_private(folder: Path) -> None:
    """On Linux the folder must be ours, a real directory (not a link) and closed to other users."""
    if IS_WINDOWS:
        return
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise OSError(f"{folder} is not a private folder owned by you; refusing to write captures there.")
    if info.st_mode & 0o077:
        os.chmod(folder, 0o700)


def new_capture_path(filter_key: str, folder: Path | None = None) -> Path:
    folder = folder or capture_folder()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    _require_private(folder)
    old = sorted(folder.glob("netgit-*.pcap"), key=lambda p: (p.stat().st_mtime, p.name))
    for path in old[:max(0, len(old) - KEEP_CAPTURES + 1)]:
        try:
            path.unlink()
        except OSError:
            pass
    stem = f"netgit-{datetime.now():%Y%m%d-%H%M%S-%f}-{filter_key}"
    path, number = folder / f"{stem}.pcap", 1
    while path.exists():      # the Windows clock is coarse enough to repeat a timestamp
        number += 1
        path = folder / f"{stem}-{number}.pcap"
    return path


def capture_command(tools: Tools, device: str, chosen: Filter, seconds: int, path: Path) -> list[str]:
    command = [tools.dumpcap, "-i", device, "-p",        # -p: no promiscuous mode
               "-a", f"duration:{int(seconds)}", "-a", f"filesize:{MAX_CAPTURE_KB}",
               "-P", "-q", "-w", str(path)]              # -P: classic .pcap format
    if chosen.capture:
        command += ["-f", chosen.capture]
    return command


class Capture:
    """One timed capture. run() blocks; cancel() may be called from any thread."""

    def __init__(self, tools: Tools, device: str, chosen: Filter, seconds: int, path: Path,
                 popen=subprocess.Popen):
        if device.startswith("-") or not device:
            raise ValueError("Invalid capture interface.")
        if seconds not in DURATIONS and not 1 <= seconds <= 300:
            raise ValueError("Capture duration must be between 1 and 300 seconds.")
        self.path, self.seconds = Path(path), seconds
        self.command = capture_command(tools, device, chosen, seconds, self.path)
        self._popen = popen
        self._process = None
        self._lock = threading.Lock()
        self.cancelled = False

    def cancel(self) -> None:
        with self._lock:
            self.cancelled = True
            if self._process and self._process.poll() is None:
                self._process.kill()

    def run(self) -> str:
        """Returns an error message, or an empty string on success."""
        with self._lock:
            if self.cancelled:
                return ""
            try:
                # output goes to a file so a chatty child can never fill a pipe and stall
                log = tempfile.TemporaryFile()
            except OSError as exc:
                return f"Could not start the capture: {exc}"
            try:
                self._process = self._popen(self.command, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                            **_hidden())
            except OSError as exc:
                log.close()
                return f"Could not start the capture: {exc}"
        deadline = time.monotonic() + self.seconds + 20
        timed_out = False
        while self._process.poll() is None:
            if time.monotonic() > deadline:
                timed_out = True
                self._process.kill()
            time.sleep(0.1)
        with log:
            log.seek(0)
            messages = log.read().decode("utf-8", errors="replace").strip()
        if self.cancelled:
            self._discard_partial()
            return ""
        if timed_out:
            self._discard_partial()
            return "The capture did not stop on time and was ended."
        if self._process.returncode != 0 or not self.path.is_file():
            self._discard_partial()
            last = (messages.splitlines() or ["dumpcap reported an error"])[-1]
            return f"Capture failed: {last}"
        return ""

    def _discard_partial(self) -> None:
        """A capture that did not finish is of no use and may hold traffic: do not leave it behind."""
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass


# -- decoding ----------------------------------------------------------------
FIELDS = (
    "frame.time_relative", "frame.len", "frame.protocols", "eth.src", "eth.dst", "ip.src", "ip.dst",
    "ipv6.src", "ipv6.dst", "arp.opcode", "arp.src.proto_ipv4", "arp.dst.proto_ipv4", "arp.src.hw_mac",
    "dns.id", "dns.flags.response", "dns.flags.rcode", "dns.qry.name", "dhcp.option.dhcp", "dhcp.id",
    "dhcp.option.dhcp_server_id", "tcp.stream", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission", "tcp.flags.reset",
)


def decode_command(tools: Tools, path: Path) -> list[str]:
    # an absolute path can never be read by tshark as an option
    command = [tools.tshark, "-n", "-r", os.path.abspath(os.fspath(path)), "-c", str(MAX_PACKETS), "-T", "fields",
               "-E", "separator=/t", "-E", "occurrence=f"]
    for name in FIELDS:
        command += ["-e", name]
    return command


def parse_fields(output: str) -> list[dict]:
    packets = []
    for line in output.split("\n"):
        values = line.rstrip("\r").split("\t")
        if len(values) == len(FIELDS):
            packets.append(dict(zip(FIELDS, values)))
    return packets


def decode(tools: Tools, path: Path, run=subprocess.run) -> list[dict]:
    try:
        proc = run(decode_command(tools, path), capture_output=True, text=True, encoding="utf-8",
                   errors="replace", timeout=180, stdin=subprocess.DEVNULL, **_hidden())
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"tshark could not read the capture: {exc}") from exc
    packets = parse_fields(proc.stdout)
    # a size-limited capture can end mid-packet: keep what decoded
    if proc.returncode != 0 and not packets:
        reason = (proc.stderr.strip().splitlines() or ["unknown error"])[-1]
        raise RuntimeError(f"tshark failed: {reason}")
    return packets


# -- insights ----------------------------------------------------------------
def _true(value: str) -> bool:
    return value.strip().lower() in ("1", "true")


def _time(packet) -> float:
    try:
        return float(packet["frame.time_relative"])
    except ValueError:
        return 0.0


def _int(value: str) -> int | None:
    try:
        return int(value, 0)
    except ValueError:
        return None


def insight(status: Status, title: str, summary: str, details=(), advice: str = "",
            display_filter: str = "") -> CheckResult:
    """Findings reuse CheckResult so the UI draws them like scan cards."""
    return CheckResult(status, summary, details=list(details), recommendation=advice,
                       fix_command=display_filter, check_id="capture", title=title, layer=LAYER)


def _source(p) -> str:
    return p["ip.src"] or p["ipv6.src"] or p["eth.src"]


def overview(packets) -> CheckResult:
    total = sum(_int(p["frame.len"]) or 0 for p in packets)
    protocols = Counter(next((x for x in reversed(p["frame.protocols"].split(":"))
                              if x not in ("data", "")), "unknown") for p in packets)
    talkers = Counter()
    for p in packets:
        talkers[_source(p)] += _int(p["frame.len"]) or 0
    details = ["Protocols: " + ", ".join(f"{name} {count}" for name, count in protocols.most_common(6))]
    details += [f"Sender {who}: {size / 1024:.1f} KB" for who, size in talkers.most_common(5) if who]
    return insight(Status.INFO, "Traffic overview",
                   f"{len(packets)} packets, {total / 1024:.1f} KB captured.", details)


def dns_insights(packets) -> list[CheckResult]:
    queries, replies, errors = {}, set(), defaultdict(list)
    end = max((_time(p) for p in packets), default=0)
    for p in packets:
        if not p["dns.id"] or "mdns" in p["frame.protocols"] or "llmnr" in p["frame.protocols"]:
            continue
        # a lookup is identified by id, name and the client port
        response = _true(p["dns.flags.response"])
        port = (p["udp.dstport"] or p["tcp.dstport"]) if response else (p["udp.srcport"] or p["tcp.srcport"])
        key = (p["dns.id"], p["dns.qry.name"].lower(), port)
        if response:
            replies.add(key)
            code = _int(p["dns.flags.rcode"])
            if code:
                errors[code].append((p["dns.qry.name"], _source(p)))
        else:
            queries.setdefault(key, (_time(p), p["ip.dst"] or p["ipv6.dst"], p["dns.qry.name"]))
    if not queries and not replies:
        return [insight(Status.INFO, "DNS", "No DNS traffic was seen in this capture.",
                        advice="Browse to a few sites during the capture. Encrypted DNS (DoH) is not visible.")]
    found = []
    unanswered = [v for k, v in queries.items() if k not in replies and end - v[0] > 1.5]
    if unanswered:
        servers = Counter(v[1] for v in unanswered)
        share = len(unanswered) / max(len(queries), 1)
        found.append(insight(
            Status.FAIL if share > 0.2 else Status.WARN, "Unanswered DNS queries",
            f"{len(unanswered)} of {len(queries)} lookups got no reply. Worst server: "
            f"{servers.most_common(1)[0][0]}.",
            [f"{name} -> {server}" for _, server, name in unanswered[:8]],
            "Check that the DNS server is online and UDP 53 is not filtered.",
            "dns.flags.response == 0"))
    labels = {1: "format error", 2: "server failure", 3: "name does not exist", 5: "refused"}
    for code, items in sorted(errors.items()):
        label = labels.get(code, f"error code {code}")
        serious = code in (2, 5)
        found.append(insight(
            Status.WARN if serious or len(items) > 5 else Status.INFO, f"DNS: {label}",
            f"{len(items)} reply(ies) returned '{label}'.",
            [f"{name} (from {server})" for name, server in items[:8]],
            "Check the DNS server's forwarders and zones." if serious else
            "Some 'does not exist' replies are normal (search suffixes). Check unexpected names.",
            f"dns.flags.rcode == {code}"))
    if not found:
        found.append(insight(Status.PASS, "DNS", f"All {len(queries)} DNS lookups in this capture were answered "
                                                 "without errors."))
    return found


DHCP_NAMES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release",
              8: "Inform"}


def dhcp_insights(packets) -> list[CheckResult]:
    messages = [(p, _int(p["dhcp.option.dhcp"])) for p in packets if p["dhcp.option.dhcp"]]
    if not messages:
        return [insight(Status.INFO, "DHCP", "No DHCP messages were seen in this capture.",
                        advice="Run 'ipconfig /renew' while capturing to force a handshake.")]
    seen = Counter(kind for _, kind in messages)
    timeline = [f"{_time(p):6.2f}s  {DHCP_NAMES.get(kind, kind)}  {p['ip.src']} -> {p['ip.dst']}"
                for p, kind in messages[:12]]
    servers = sorted({p["dhcp.option.dhcp_server_id"] or p["ip.src"] for p, kind in messages if kind in (2, 5)})
    found = []
    if len(servers) > 1:
        found.append(insight(Status.WARN, "Multiple DHCP servers",
                             f"Replies came from {len(servers)} servers: {', '.join(servers)}.", timeline,
                             "Unless this is a planned failover pair, look for a rogue router on the LAN.",
                             "dhcp.option.dhcp == 2 || dhcp.option.dhcp == 5"))
    if seen[6]:
        found.append(insight(Status.FAIL, "DHCP request rejected", f"The server sent {seen[6]} NAK(s).", timeline,
                             "The PC is asking for an address that is not valid here (wrong VLAN or scope).",
                             "dhcp.option.dhcp == 6"))
    if seen[4]:
        found.append(insight(Status.FAIL, "Address declined", "A client declined an offered address, usually "
                             "because it is already in use.", timeline, "Look for an IP conflict.",
                             "dhcp.option.dhcp == 4"))
    if seen[1] and not seen[2] and not seen[5]:
        found.append(insight(Status.FAIL, "No DHCP offer", f"{seen[1]} Discover(s) went unanswered.", timeline,
                             "Check the DHCP server, scope, VLAN and relay (ip helper-address).", "dhcp"))
    elif seen[3] and not seen[5] and not seen[6]:
        found.append(insight(Status.WARN, "Request not acknowledged", "A DHCP Request got no ACK during the "
                             "capture.", timeline, "Capture again for longer and check the server.", "dhcp"))
    if not found:
        if seen[5]:
            full = " (full Discover, Offer, Request, ACK)" if seen[1] and seen[2] and seen[3] else ""
            found.append(insight(Status.PASS, "DHCP handshake", f"The server acknowledged the lease{full}.",
                                 timeline))
        else:
            found.append(insight(Status.INFO, "DHCP activity", "DHCP messages seen, but no complete exchange.",
                                 timeline))
    return found


def arp_insights(packets) -> list[CheckResult]:
    arps = [p for p in packets if p["arp.opcode"]]
    broadcast = [p for p in packets if p["eth.dst"].lower() == "ff:ff:ff:ff:ff:ff"]
    if not arps and not broadcast:
        return [insight(Status.INFO, "ARP / broadcast", "No ARP or broadcast frames were seen.")]
    duration = max(max((_time(p) for p in packets), default=0), 1.0)
    found = []
    claims = defaultdict(set)
    for p in arps:
        ip, mac = p["arp.src.proto_ipv4"], p["arp.src.hw_mac"].lower()
        if ip and ip != "0.0.0.0" and mac:
            claims[ip].add(mac)
    conflicts = {ip: macs for ip, macs in claims.items() if len(macs) > 1}
    if conflicts:
        found.append(insight(
            Status.FAIL, "One IP claimed by several devices",
            f"{len(conflicts)} IP address(es) were announced by more than one MAC.",
            [f"{ip}: {', '.join(sorted(m))}" for ip, m in list(conflicts.items())[:8]],
            "This indicates an IP conflict, a failover event or ARP spoofing. Trace the MACs on the switch.",
            "arp.duplicate-address-detected"))
    requests = Counter((p["arp.src.proto_ipv4"], p["arp.dst.proto_ipv4"]) for p in arps
                       if _int(p["arp.opcode"]) == 1 and p["arp.src.proto_ipv4"] != p["arp.dst.proto_ipv4"])
    answered = set(claims)
    silent = [(pair, n) for pair, n in requests.most_common() if n >= 3 and pair[1] not in answered]
    if silent:
        found.append(insight(
            Status.INFO, "Repeated ARP requests without a visible answer",
            f"{len(silent)} address(es) were asked for repeatedly.",
            [f"{asker} asked for {wanted} {n} times" for (asker, wanted), n in silent[:8]],
            "The target may be off. Replies to other hosts are not visible on a switched port.", "arp.opcode == 1"))
    rate = len(broadcast) / duration
    if rate > 100:
        top = Counter(p["eth.src"] for p in broadcast).most_common(5)
        found.append(insight(
            Status.FAIL if rate > 500 else Status.WARN, "Heavy broadcast traffic",
            f"{rate:.0f} broadcast frames per second.", [f"{mac}: {n} frames" for mac, n in top],
            "Check for a switching loop or a faulty NIC; verify spanning tree.", "eth.dst == ff:ff:ff:ff:ff:ff"))
    if not conflicts and rate <= 100:
        found.append(insight(Status.PASS, "ARP / broadcast",
                             f"{len(arps)} ARP and {len(broadcast)} broadcast frames ({rate:.1f}/s); "
                             "no duplicate IP claims."))
    return found


def tcp_insights(packets) -> list[CheckResult]:
    tcp = [p for p in packets if p["tcp.stream"]]
    if not tcp:
        return [insight(Status.INFO, "TCP", "No TCP packets were seen in this capture.")]
    again = [p for p in tcp if p["tcp.analysis.retransmission"] or p["tcp.analysis.fast_retransmission"]]
    percent = 100 * len(again) / len(tcp)
    pairs = Counter(f"{_source(p)}:{p['tcp.srcport']} -> {p['ip.dst'] or p['ipv6.dst']}:{p['tcp.dstport']}"
                    for p in again)
    found = []
    summary = f"{len(again)} of {len(tcp)} TCP packets were retransmitted ({percent:.1f}%)."
    if len(tcp) < 100:
        status = Status.INFO
        summary += " Too few packets to judge."
    elif percent > 5:
        status = Status.FAIL
    elif percent > 1:
        status = Status.WARN
    else:
        status = Status.PASS
    advice = ("Packet loss on the path: check cabling, Wi-Fi, duplex and congestion; compare with Watch Mode."
              if status in (Status.WARN, Status.FAIL) else "")
    found.append(insight(status, "TCP retransmissions", summary,
                         [f"{pair}: {n}" for pair, n in pairs.most_common(6)], advice,
                         "tcp.analysis.retransmission" if again else ""))
    resets = [p for p in tcp if _true(p["tcp.flags.reset"])]
    if len(resets) >= 10 and len(resets) / len(tcp) > 0.02:
        who = Counter(f"{_source(p)}:{p['tcp.srcport']}" for p in resets)
        found.append(insight(Status.WARN, "Many TCP resets", f"{len(resets)} connections or packets were reset.",
                             [f"{k}: {n}" for k, n in who.most_common(6)],
                             "A closed port, firewall or crashing service may be rejecting connections.",
                             "tcp.flags.reset == 1"))
    return found


ANALYSERS = {"dns": [dns_insights], "dhcp": [dhcp_insights], "arp": [arp_insights], "tcp": [tcp_insights],
             "all": [dns_insights, dhcp_insights, arp_insights, tcp_insights]}


def analyze_packets(packets: list[dict], filter_key: str) -> list[CheckResult]:
    if not packets:
        return [insight(Status.INFO, "Nothing captured", "No matching packets arrived during the capture, so "
                        "nothing can be concluded.", advice=FILTERS[filter_key].hint)]
    found = [overview(packets)]
    for analyser in ANALYSERS[filter_key]:
        results = analyser(packets)
        if filter_key == "all":   # skip "nothing seen" cards when everything was captured
            results = [r for r in results if not (r.status is Status.INFO and r.summary.startswith("No "))]
        found += results
    order = [Status.FAIL, Status.WARN, Status.PASS, Status.INFO, Status.SKIP]
    return [found[0], *sorted(found[1:], key=lambda r: order.index(r.status))]


def headline(insights: list[CheckResult]) -> str:
    bad = [i for i in insights if i.status in (Status.FAIL, Status.WARN)]
    if bad:
        return f"{len(bad)} finding(s) need attention. First: {bad[0].summary}"
    return "No problems stood out in this capture. A short capture cannot rule out intermittent faults."
