"""Nmap integration: detection, safe command building, execution and XML parsing.

NetGit does not bundle Nmap. It runs a copy the engineer installed.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from core.netutil import is_valid_target
from core.runner import CREATE_NO_WINDOW, IS_WINDOWS

from .external import first_file, first_trusted_file, program_files, under_program_files

DOWNLOAD_URL = "https://nmap.org/download.html"
INSTALL_COMMAND = ("winget install --id Insecure.Nmap -e" if IS_WINDOWS
                   else "sudo apt install nmap     # or your distribution's package manager")
MAX_TARGETS = 8
MIN_PREFIX = 20          # largest block accepted: 4096 addresses
MAX_XML_BYTES = 32 * 1024 * 1024      # a scan of 4096 hosts is a few MB; this only stops runaway output


@dataclass(frozen=True)
class Profile:
    key: str
    label: str
    args: tuple[str, ...]
    timeout_s: int
    intrusive: bool
    description: str


PROFILES = {p.key: p for p in (
    Profile("discovery", "Quick Host Discovery (-sn)", ("-sn",), 600, False,
            "Finds live hosts. No port scan."),
    Profile("services", "Top Ports & Service Version (-sV -F)", ("-sV", "-F"), 1800, False,
            "Probes the 100 most common ports and identifies the services."),
    # 'and not dos' keeps denial-of-service scripts out of the vulnerability category
    Profile("vuln", "OS & Vulnerability Check (-O --script vuln)",
            ("-O", "--script", "vuln and not dos"), 3600, True,
            "Intrusive: runs vulnerability scripts (denial-of-service scripts excluded). "
            "Can take a long time and may disturb fragile devices."),
)}


def candidate_paths() -> list[Path]:
    """Only administrator-controlled locations: safe even when NetGit is elevated, so PATH is not trusted."""
    if not IS_WINDOWS:
        return [Path("/usr/bin/nmap"), Path("/usr/local/bin/nmap"), Path("/snap/bin/nmap")]
    found: list[Path] = []
    try:
        import winreg
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Nmap", 0,
                                    winreg.KEY_READ | view) as key:
                    folder = winreg.QueryValueEx(key, "")[0]
                    if under_program_files(folder):
                        found.append(Path(folder) / "nmap.exe")
            except OSError:
                continue
    except ImportError:
        pass
    for base in program_files():
        found.append(Path(base) / "Nmap" / "nmap.exe")
    return found


def find_nmap(paths: list[Path] | None = None) -> str | None:
    if paths is None:
        found = candidate_paths()
        return first_file(found) if IS_WINDOWS else first_trusted_file(found)
    return first_file(paths)


_RANGE = re.compile(r"^((?:\d{1,3}\.){3})(\d{1,3})-(\d{1,3})$")


def parse_targets(text: str) -> list[str]:
    """Accept IPs, host names, IPv4 CIDR blocks and last-octet ranges.

    Raises ValueError with a message suitable for the user.
    """
    tokens = [v for v in re.split(r"[\s,]+", text.strip()) if v]
    if not tokens:
        raise ValueError("Enter a target, for example 192.168.1.0/24.")
    if len(tokens) > MAX_TARGETS:
        raise ValueError(f"Use at most {MAX_TARGETS} targets per scan.")
    for token in tokens:
        if token.startswith("-"):
            raise ValueError(f"'{token}' is not a target (options are not allowed here).")
        match = _RANGE.match(token)
        if match:
            start, end = int(match.group(2)), int(match.group(3))
            if is_valid_target(match.group(1) + match.group(2)) and start <= end <= 255:
                continue
        elif "/" in token:
            try:
                network = ipaddress.IPv4Network(token, strict=False)
            except ValueError:
                pass
            else:
                if network.prefixlen < MIN_PREFIX:
                    raise ValueError(f"{token} is too large. Use /{MIN_PREFIX} or smaller blocks.")
                continue
        elif is_valid_target(token) and ":" not in token:
            # reject malformed dotted numbers such as 300.1.1.1
            if re.fullmatch(r"[\d.]+", token):
                try:
                    ipaddress.IPv4Address(token)
                except ValueError:
                    raise ValueError(f"'{token}' is not a valid IPv4 address.") from None
            continue
        raise ValueError(f"'{token}' is not a valid host, IPv4 block or range.")
    return tokens


def has_public_target(targets: list[str]) -> bool:
    """True if any literal target lies outside private address space (names count as unknown)."""
    for token in targets:
        base = token.split("/")[0].split("-")[0]
        try:
            if not ipaddress.IPv4Address(base).is_private:
                return True
        except ValueError:
            return True
    return False


def build_command(nmap_path: str, profile: Profile, targets: list[str]) -> list[str]:
    return [nmap_path, *profile.args, "--stats-every", "2s", "-oX", "-", *targets]


@dataclass
class Port:
    number: int
    protocol: str
    state: str
    service: str = ""
    version: str = ""
    scripts: list = field(default_factory=list)      # (id, output)

    @property
    def vulnerable(self) -> bool:
        return any(is_vulnerable(output) for _, output in self.scripts)


@dataclass
class Host:
    address: str
    state: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os_guess: str = ""
    ports: list = field(default_factory=list)
    scripts: list = field(default_factory=list)

    @property
    def vulnerable(self) -> bool:
        return (any(p.vulnerable for p in self.ports)
                or any(is_vulnerable(output) for _, output in self.scripts))


def is_vulnerable(output: str) -> bool:
    return bool(re.search(r"State:\s*(LIKELY\s+)?VULNERABLE", output))


def _scripts(node) -> list:
    return [(s.get("id", ""), s.get("output", "").strip()) for s in node.findall("script")]


def parse_xml(text: str) -> list[Host]:
    start = text.find("<?xml")
    if start < 0:
        raise ValueError("Nmap produced no XML output.")
    if len(text) > MAX_XML_BYTES:
        raise ValueError("Nmap produced more output than NetGit will read.")
    document = text[start:].strip()
    # Nmap writes a bare '<!DOCTYPE nmaprun>'. Anything with an internal subset or external id is not
    # Nmap's: refusing it closes the entity-expansion tricks a hostile device could try to smuggle through.
    doctype = re.search(r"<!DOCTYPE([^>]*)>?", document[:4000], re.IGNORECASE)
    if "<!ENTITY" in document.upper() or (doctype and not re.fullmatch(r"\s+nmaprun\s*", doctype.group(1))):
        raise ValueError("Nmap output contained an unexpected DTD and was rejected.")
    try:
        root = ET.fromstring(document)
    except ET.ParseError as exc:
        raise ValueError(f"Nmap output was incomplete: {exc}") from exc
    hosts = []
    for node in root.findall("host"):
        status = node.find("status")
        addresses = {a.get("addrtype"): a for a in node.findall("address")}
        ip = addresses.get("ipv4", addresses.get("ipv6"))
        mac = addresses.get("mac")
        name = node.find("hostnames/hostname")
        match = node.find("os/osmatch")
        host = Host(
            address=ip.get("addr", "") if ip is not None else "",
            state=status.get("state", "") if status is not None else "",
            hostname=name.get("name", "") if name is not None else "",
            mac=mac.get("addr", "") if mac is not None else "",
            vendor=mac.get("vendor", "") if mac is not None else "",
            os_guess=f"{match.get('name')} ({match.get('accuracy')}%)" if match is not None else "")
        for item in node.findall("ports/port"):
            state = item.find("state")
            service = item.find("service")
            attrs = service.attrib if service is not None else {}
            version = " ".join(attrs[k] for k in ("product", "version", "extrainfo") if attrs.get(k))
            host.ports.append(Port(int(item.get("portid", 0)), item.get("protocol", ""),
                                   state.get("state", "") if state is not None else "",
                                   attrs.get("name", ""), version, _scripts(item)))
        hostscript = node.find("hostscript")
        if hostscript is not None:
            host.scripts = _scripts(hostscript)
        if host.state != "down":
            hosts.append(host)
    return hosts


@dataclass
class ScanOutcome:
    hosts: list
    command: str
    duration_s: float
    error: str = ""
    cancelled: bool = False
    warnings: str = ""


class NmapScan:
    """One nmap run. run() blocks; cancel() may be called from any thread."""

    _PERCENT = re.compile(r'<taskprogress task="([^"]*)"[^>]*percent="([\d.]+)"')

    def __init__(self, nmap_path: str, profile: Profile, targets: list[str], popen=subprocess.Popen):
        self.profile = profile
        self.command = build_command(nmap_path, profile, targets)
        self._popen = popen
        self._process = None
        self._cancel = threading.Event()
        self._lock = threading.Lock()

    def cancel(self) -> None:
        with self._lock:
            self._cancel.set()
            if self._process and self._process.poll() is None:
                self._process.kill()

    def run(self, on_progress=None) -> ScanOutcome:
        started = time.monotonic()
        shown = subprocess.list2cmdline(["nmap", *self.command[1:]])

        def outcome(hosts=(), **kwargs):
            return ScanOutcome(list(hosts), shown, round(time.monotonic() - started, 1), **kwargs)

        kwargs = {"creationflags": CREATE_NO_WINDOW} if sys.platform == "win32" else {}
        with self._lock:
            if self._cancel.is_set():
                return outcome(cancelled=True)
            try:
                self._process = self._popen(
                    self.command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, encoding="utf-8", errors="replace", **kwargs)
            except OSError as exc:
                return outcome(error=f"Could not start Nmap: {exc}")
        out: list[str] = []
        err: list[str] = []

        def drain(stream, sink, report):
            size = 0
            for line in stream:
                size += len(line)
                if size > MAX_XML_BYTES:
                    self._process.kill()          # runaway output: stop the scan instead of filling memory
                    return
                sink.append(line)
                match = report and self._PERCENT.search(line)
                if match:
                    report(match.group(1), float(match.group(2)))

        readers = [threading.Thread(target=drain, args=(self._process.stdout, out, on_progress), daemon=True),
                   threading.Thread(target=drain, args=(self._process.stderr, err, None), daemon=True)]
        for reader in readers:
            reader.start()
        timed_out = False
        while self._process.poll() is None:
            if time.monotonic() - started > self.profile.timeout_s:
                timed_out = True
                self._process.kill()
            time.sleep(0.1)
        for reader in readers:
            reader.join(timeout=5)
        warnings = "".join(err).strip()
        if self._cancel.is_set():
            return outcome(cancelled=True, warnings=warnings)
        if timed_out:
            return outcome(error=f"Scan exceeded {self.profile.timeout_s // 60} minutes and was stopped.")
        try:
            hosts = parse_xml("".join(out))
        except ValueError as exc:
            return outcome(error=warnings.splitlines()[-1] if warnings else str(exc), warnings=warnings)
        if self._process.returncode != 0:
            return outcome(hosts, error=warnings.splitlines()[-1] if warnings else "Nmap reported an error.",
                           warnings=warnings)
        return outcome(hosts, warnings=warnings)


def summarize(hosts: list) -> str:
    open_ports = sum(1 for h in hosts for p in h.ports if p.state == "open")
    flagged = sum(1 for h in hosts if h.vulnerable)
    text = f"{len(hosts)} host(s) up, {open_ports} open port(s)"
    return text + (f", {flagged} host(s) with findings marked VULNERABLE" if flagged else "") + "."


def _safe_cell(value) -> str:
    """Scanned devices control banners: stop spreadsheets treating them as formulas."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(hosts: list, anonymize: bool = True) -> str:
    """The results table. Addresses, MACs, host names and anything token-like are masked unless asked not to."""
    if anonymize:
        from core.redact import ReportAnonymizer
        mask = ReportAnonymizer({h.hostname: "HOSTNAME" for h in hosts if h.hostname}).text
    else:
        mask = str
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["address", "hostname", "mac", "vendor", "os", "port", "protocol", "state",
                     "service", "version", "vulnerable"])
    for host in hosts:
        base = [host.address, host.hostname, host.mac, host.vendor, host.os_guess]
        for port in host.ports or [None]:
            extra = ([port.number, port.protocol, port.state, port.service, port.version,
                      "yes" if port.vulnerable else ""] if port
                     else ["", "", host.state, "", "", "yes" if host.vulnerable else ""])
            writer.writerow([_safe_cell(mask(str(v))) for v in base + extra])
    return buffer.getvalue()
