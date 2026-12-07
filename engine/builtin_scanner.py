"""Built-in LAN discovery and port sweep. Pure Python: no Nmap, Npcap or other tools.

Hosts on the local segment are found with ARP (Windows SendARP), so devices that
drop TCP are still listed. Only private address ranges can be swept.
"""
from __future__ import annotations

import ipaddress
import queue
import socket
import struct
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from core.models import CheckResult, Layer, Status
from core.netutil import is_apipa
from core.runner import IS_WINDOWS

PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 135: "MS RPC",
         139: "NetBIOS", 443: "HTTPS", 445: "SMB", 3389: "RDP", 8080: "HTTP alternate"}
MAX_HOSTS = 1024
MAX_WORKERS = 256          # sockets in flight at once, whatever a caller asks for
NAME_WORKERS = 32          # reverse lookups run in a small pool, never one thread per host
PRIVATE_RANGES = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                          "169.254.0.0/16"))
# port -> (status, why it matters, what to do)
RISKS = {
    23: (Status.FAIL, "Telnet sends passwords in clear text.",
         "Disable Telnet and use SSH. Check the device's management settings."),
    21: (Status.WARN, "FTP sends passwords and files in clear text.",
         "Replace with SFTP or FTPS, or disable the service if unused."),
    3389: (Status.WARN, "Remote Desktop is reachable from this PC's network position.",
           "Confirm it is intended, require Network Level Authentication and never expose it to the internet."),
}


class TargetError(ValueError):
    pass


def parse_sweep_targets(text: str) -> list[str]:
    """Private IPv4 addresses or CIDR blocks, comma or space separated."""
    addresses: dict[str, None] = {}
    items = [i for i in text.replace(",", " ").split() if i]
    if not items:
        raise TargetError("Enter a subnet such as 192.168.1.0/24.")
    for item in items:
        try:
            network = ipaddress.IPv4Network(item, strict=False)
        except ValueError:
            raise TargetError(f"'{item}' is not an IPv4 address or subnet.") from None
        # RFC 1918 and link-local only. ipaddress.is_private also admits 0/8, 127/8, 192.0.2/24, 240/4 and so on
        if not any(network.subnet_of(allowed) for allowed in PRIVATE_RANGES):
            raise TargetError(f"{item} is not a private network. The built-in sweep only scans local ranges.")
        if network.num_addresses > MAX_HOSTS:
            raise TargetError(f"{item} is too large; use /22 or smaller.")
        hosts = [network.network_address] if network.prefixlen == 32 else network.hosts()
        addresses.update(dict.fromkeys(str(h) for h in hosts))
        if len(addresses) > MAX_HOSTS:
            raise TargetError(f"Too many addresses; the limit is {MAX_HOSTS}.")
    return list(addresses)


def default_target(local_ip: str, local_subnet: str) -> str:
    """The active subnet, narrowed to the PC's /24 when the network is larger."""
    try:
        network = ipaddress.IPv4Network(local_subnet, strict=False)
        if is_apipa(local_ip) or not network.is_private:
            return ""
        if network.prefixlen < 24:
            network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
        return str(network)
    except ValueError:
        return ""


def parse_proc_arp(text: str, ip: str) -> str:
    """Look an address up in /proc/net/arp text (the kernel's neighbour cache)."""
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[0] == ip and parts[2] != "0x0" and parts[3] != "00:00:00:00:00:00":
            return parts[3].upper().replace(":", "-")
    return ""


def linux_arp_lookup(ip: str) -> str:
    try:
        with open("/proc/net/arp", encoding="ascii", errors="replace") as handle:
            return parse_proc_arp(handle.read(), ip)
    except OSError:
        return ""


# -- probes --------------------------------------------------------------------
def arp_lookup(ip: str) -> str:
    """MAC address of a host on the local segment, or ''."""
    if not IS_WINDOWS:
        return linux_arp_lookup(ip)
    import ctypes
    iphlpapi = ctypes.WinDLL("iphlpapi")
    send = iphlpapi.SendARP
    send.restype = ctypes.c_ulong
    send.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    destination = struct.unpack("<L", socket.inet_aton(ip))[0]
    buffer = (ctypes.c_ubyte * 8)()
    length = ctypes.c_ulong(len(buffer))
    if send(destination, 0, buffer, ctypes.byref(length)) != 0 or length.value != 6:
        return ""
    mac = "-".join(f"{b:02X}" for b in buffer[:6])
    return "" if mac == "00-00-00-00-00-00" else mac


def probe_port(ip: str, port: int, timeout: float = 0.7) -> str:
    """'open', 'closed' (host answered) or 'filtered' (silence)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
            return "open"
        except ConnectionRefusedError:
            return "closed"
        except OSError:
            return "filtered"


def reverse_name(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


@dataclass
class SweepHost:
    ip: str
    mac: str = ""
    name: str = ""
    ports: list = field(default_factory=list)


@dataclass
class SweepOutcome:
    hosts: list
    scanned: int
    duration_s: float = 0.0
    cancelled: bool = False
    arp_used: bool = False


class Sweep:
    def __init__(self, targets: list[str], local_subnet: str = "", ports=tuple(PORTS), arp=None,
                 probe=probe_port, namer=reverse_name, workers: int = 128, name_timeout: float = 5.0):
        self.targets = list(targets)
        self.ports = tuple(dict.fromkeys(p for p in ports if isinstance(p, int) and 0 < p < 65536))
        self.arp = arp if arp is not None else (arp_lookup if IS_WINDOWS else None)
        self.probe, self.namer, self.name_timeout = probe, namer, name_timeout
        self.workers = max(1, min(int(workers), MAX_WORKERS))
        try:
            self.local = ipaddress.IPv4Network(local_subnet, strict=False) if local_subnet else None
        except ValueError:
            self.local = None
        self.cancelled = threading.Event()

    def cancel(self) -> None:
        self.cancelled.set()

    def _parallel(self, function, jobs, progress, label):
        """Yields (job, result). Stops handing out work once cancelled."""
        def guarded(job):
            if self.cancelled.is_set():
                return None
            try:
                return function(*job)
            except Exception:      # one broken probe (a failed ARP call, say) must not abort the whole sweep
                return None

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {pool.submit(guarded, job): job for job in jobs}
            for done, future in enumerate(as_completed(futures), 1):
                if done % 16 == 0 or done == len(futures):
                    progress(label, done, len(futures))
                result = future.result()
                if result is not None:
                    yield futures[future], result

    def _names(self, hosts: dict) -> None:
        """Reverse lookups cannot be interrupted, so a few daemon workers share one deadline."""
        found: dict = {}
        pending: queue.Queue = queue.Queue()
        for ip in hosts:
            pending.put(ip)

        def work():
            while time.monotonic() < deadline:
                try:
                    ip = pending.get_nowait()
                except queue.Empty:
                    return
                try:
                    found[ip] = self.namer(ip)
                except Exception:
                    found[ip] = ""

        deadline = time.monotonic() + self.name_timeout
        threads = [threading.Thread(target=work, daemon=True) for _ in range(min(NAME_WORKERS, len(hosts)))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        for ip, name in list(found.items()):
            hosts[ip].name = name

    def run(self, progress=lambda label, done, total: None) -> SweepOutcome:
        started = time.monotonic()
        on_segment = [ip for ip in self.targets
                      if self.arp and self.local and ipaddress.IPv4Address(ip) in self.local]
        hosts: dict[str, SweepHost] = {}
        for (ip,), mac in self._parallel(self.arp, [(ip,) for ip in on_segment], progress, "ARP discovery"):
            if mac:
                hosts[ip] = SweepHost(ip, mac)
        arp_used = bool(hosts)
        # if ARP found nothing at all it is not working, so probe everything instead
        skip = set(on_segment) if arp_used else set()
        wanted = [ip for ip in self.targets if ip in hosts or ip not in skip]
        jobs = [(ip, port) for ip in wanted for port in self.ports]
        for (ip, port), state in self._parallel(self.probe, jobs, progress, "Port sweep"):
            if state in ("open", "closed"):
                host = hosts.setdefault(ip, SweepHost(ip))
                if state == "open":
                    host.ports.append(port)
        if not self.cancelled.is_set():
            self._names(hosts)
        ordered = sorted(hosts.values(), key=lambda h: ipaddress.IPv4Address(h.ip))
        for host in ordered:
            host.ports.sort()
        return SweepOutcome(ordered, len(self.targets), round(time.monotonic() - started, 1),
                            self.cancelled.is_set(), arp_used)


# -- findings ------------------------------------------------------------------
def _finding(status, check_id, title, summary, **extra) -> CheckResult:
    return CheckResult(status, summary, check_id=check_id, title=title, layer=Layer.SEC.value, **extra)


def _describe(host: SweepHost) -> str:
    who = "  ".join(v for v in (host.ip, host.name, host.mac) if v)
    ports = ", ".join(f"{p}/{PORTS.get(p, '?')}" for p in host.ports) or "no common ports open"
    return f"{who}: {ports}"


def sweep_results(outcome: SweepOutcome) -> list[CheckResult]:
    sensitive = {h.name: "HOSTNAME" for h in outcome.hosts if h.name}
    sensitive.update({h.name.split(".")[0]: "HOSTNAME" for h in outcome.hosts if "." in h.name})
    open_count = sum(len(h.ports) for h in outcome.hosts)
    method = "ARP and TCP" if outcome.arp_used else "TCP only (hosts that drop every probe are not seen)"
    summary = (f"{len(outcome.hosts)} host(s) answered out of {outcome.scanned} address(es); "
               f"{open_count} open common port(s).")
    if outcome.cancelled:
        summary = "Sweep stopped early; results are partial. " + summary
    facts = {"hosts": len(outcome.hosts), "open_ports": open_count, "sensitive": sensitive}
    results = [_finding(Status.INFO, "lan_inventory", "LAN Discovery & Port Sweep", summary,
                        details=[f"Method: {method}. Duration {outcome.duration_s} s.",
                                 *[_describe(h) for h in outcome.hosts]], facts=facts)]
    exposed = defaultdict(list)
    for host in outcome.hosts:
        for port in host.ports:
            if port in RISKS:
                exposed[port].append(host)
    for port, (status, why, advice) in RISKS.items():
        if port in exposed:
            names = exposed[port]
            results.append(_finding(
                status, f"lan_port_{port}", f"{PORTS[port]} exposed on the LAN",
                f"{PORTS[port]} (TCP {port}) is open on {len(names)} host(s). {why}",
                details=[_describe(h) for h in names], recommendation=advice,
                fix_command=f"Test-NetConnection {names[0].ip} -Port {port}", facts={"sensitive": sensitive}))
    shared = defaultdict(list)
    for host in outcome.hosts:
        if host.mac:
            shared[host.mac].append(host.ip)
    repeated = {mac: ips for mac, ips in shared.items() if len(ips) > 1}
    if repeated:
        results.append(_finding(
            Status.WARN, "lan_shared_mac", "One MAC answering for several addresses",
            f"{len(repeated)} MAC address(es) answered for more than one IP.",
            details=[f"{mac}: {', '.join(ips)}" for mac, ips in repeated.items()],
            recommendation="Expected for routers using proxy ARP or hosts with several addresses; otherwise "
                           "investigate possible ARP spoofing."))
    if len(results) == 1:
        if not outcome.hosts:
            results[0].status = Status.SKIP
        elif not outcome.cancelled:
            results[0].status = Status.PASS
    return results
