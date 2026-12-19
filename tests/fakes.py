"""A fake Windows machine for testing the engine without touching a network."""
import copy
import json

from core.runner import CmdResult, Runner

BASE = {
    "computer": [{"hostname": "ACC-PC-07", "os": "Microsoft Windows 11 Pro", "build": "26100",
                  "domain": "corp.example.in", "domain_joined": True, "user": "CORP\\anita"}],
    "adapters": [{"name": "Ethernet", "description": "Intel(R) Ethernet I219-LM", "index": 5, "status": "Up",
                  "media_state": "Connected", "media_type": "802.3", "speed_bps": 1e9,
                  "link_speed": "1 Gbps", "full_duplex": True, "mac": "3C-52-82-11-22-33",
                  "physical": True, "virtual": False, "vlan": ""}],
    "ip_addresses": [{"index": 5, "alias": "Ethernet", "address": "192.168.10.57", "prefix": 24,
                      "family": "IPv4", "state": "Preferred", "origin": "Dhcp"}],
    "ip_interfaces": [{"index": 5, "family": "IPv4", "dhcp": "Enabled", "mtu": 1500, "metric": 25}],
    "routes": [{"index": 5, "prefix": "0.0.0.0/0", "next_hop": "192.168.10.1", "metric": 0}],
    "dns": [{"index": 5, "servers": ["192.168.10.10", "192.168.10.11"]}],
    "profiles": [{"index": 5, "name": "corp.example.in", "category": "DomainAuthenticated"}],
    "errors": [],
}

HOSTS = "# sample\n127.0.0.1 localhost\n"


def reply(host, ms=3):
    return f"Reply from {host}: bytes=32 time={ms}ms TTL=64\n"


class FakeRunner(Runner):
    platform = "Windows"

    def __init__(self):
        self.snapshot = copy.deepcopy(BASE)
        self.dead_ping: set = set()
        self.dead_dns: set = set()
        self.system_dns = True
        self.tcp = "open"
        self.hosts_text = HOSTS
        self.max_payload = 1472
        self.proxy = {"enabled": 0, "server": "", "pac": ""}
        self.services = [{"name": n, "status": "Running", "start": "Automatic"}
                         for n in ("Dhcp", "Dnscache", "NlaSvc", "LanmanWorkstation")]
        self.events: list = []
        self.offset = 0.02
        self.reboot = {"uptime_hours": 30.5, "servicing": False, "windows_update": False,
                       "computer_rename": False, "file_renames": 0, "driver_renames": 0,
                       "network_devices": [], "devices_checked": True, "tcpip_events": 0}
        self.hostnames: dict[str, str] = {"192.168.10.1": "gw-office.corp.example.in"}
        self.commands: list = []

    def run(self, args, timeout=20, encoding=None):
        self.commands.append(args)
        exe = args[0]
        if exe == "ping.exe":
            target, count = args[-1], int(args[args.index("-n") + 1])
            too_big = "-l" in args and int(args[args.index("-l") + 1]) > self.max_payload
            if target in self.dead_ping or too_big:
                return CmdResult(1, "Request timed out.\n" * count)
            return CmdResult(0, reply(target) * count)
        if exe == "tracert.exe":
            if "8.8.8.8" in self.dead_ping:
                return CmdResult(0, "  1    <1 ms    <1 ms    <1 ms  192.168.10.1\n"
                                    "  2     *        *        *     Request timed out.\n")
            return CmdResult(0, "  1    <1 ms    <1 ms    <1 ms  192.168.10.1\n"
                                "  2     8 ms     9 ms     8 ms  100.64.0.1\n")
        if exe == "w32tm.exe":
            return CmdResult(0, f"Tracking time.windows.com\n16:00:00, {self.offset:+012.7f}s\n")
        return CmdResult(1, "")

    def ps_json(self, script, timeout=30):
        if "Get-NetTCPConnection" in script:
            return {"connections": [{"remote": "93.184.216.34", "port": 443, "process": "chrome"},
                                    {"remote": "1.2.3.4", "port": 4444, "process": "updater"},
                                    {"remote": "192.168.10.10", "port": 445, "process": "System"}],
                    "neighbors": ["192.168.10.1"]}
        if "LastBootUpTime" in script:
            return self.reboot
        if "Get-NetAdapter -ErrorAction" in script:
            return self.snapshot
        if "Get-NetNeighbor" in script:
            return {"neighbors": [{"index": 5, "ip": "192.168.10.1", "mac": "AA-BB-CC-00-00-01",
                                   "state": "Reachable"}]}
        if "Get-WinEvent" in script:
            return {"events": self.events}
        if "Get-NetFirewallProfile" in script:
            return {"profiles": [{"name": n, "enabled": "True"} for n in ("Domain", "Private", "Public")]}
        if "Get-Service" in script:
            return {"services": self.services}
        if "Resolve-DnsName" in script:
            servers = [d for d in self.snapshot["dns"][0]["servers"]] + ["1.1.1.1"]
            return {"results": [{"server": s, "ok": s not in self.dead_dns,
                                 "error": "" if s not in self.dead_dns else "timeout"} for s in servers]}
        if "ProxyEnable" in script:
            return self.proxy
        if "Get-VpnConnection" in script:
            return {"connected": []}
        raise AssertionError("unknown script")

    def tcp_probe(self, host, port, timeout=3.0):
        return self.tcp

    def resolve(self, name):
        return (["23.1.2.3"], "") if self.system_dns else ([], "failed")

    def reverse_name(self, ip: str) -> str:
        return str(self.hostnames.get(ip, ""))

    def read_text(self, path):
        return self.hosts_text


class FakeProtector:
    """Stands in for DPAPI: reversible, and never stores the plain text."""
    available = True

    def protect(self, data):
        return bytes(b ^ 0x5A for b in data[::-1])

    def unprotect(self, data):
        return bytes(b ^ 0x5A for b in data)[::-1]


class FakeHttp:
    def __init__(self):
        self.calls: list = []
        self.bad: set = set()
        self.status: dict = {}        # substring of the URL -> HTTP status
        self.release: dict | None = None

    def request(self, method, url, headers, body=None, timeout=15):
        self.calls.append((method, url, headers, body))
        for part, code in self.status.items():
            if part in url:
                return code, b"{}"
        if "api.github.com" in url:
            return (200, json.dumps(self.release).encode()) if self.release else (404, b"{}")
        if "generativelanguage" in url:
            return 200, json.dumps({"candidates": [{"content": {"parts": [
                {"text": "Your DNS server <PRIVATE-IP-1> is not answering."}]}}]}).encode()
        bad = any(url.endswith(ip) for ip in self.bad)
        if "abuseipdb" in url:
            return 200, json.dumps({"data": {"abuseConfidenceScore": 97 if bad else 0,
                                             "totalReports": 41 if bad else 0, "isp": "Example ISP",
                                             "countryCode": "NL"}}).encode()
        if "virustotal" in url:
            stats = {"malicious": 9 if bad else 0, "suspicious": 0, "harmless": 60, "undetected": 25}
            return 200, json.dumps({"data": {"attributes": {"last_analysis_stats": stats}}}).encode()
        return (201 if "supabase" in url else 200), b""


def fake_engines():
    """The optional scan engines against a simulated LAN, with the outside world unreachable."""
    from engine.scan_plan import Engines
    lan = {"192.168.10.1": {23, 80}, "192.168.10.10": {53, 445}}

    def probe(ip, port, timeout=0.7):
        if ip not in lan:
            return "filtered"
        return "open" if port in lan[ip] else "closed"

    def unreachable(*args, **kwargs):
        raise OSError("offline")

    return Engines(arp=lambda ip: "AA-BB-CC-00-00-" + ip.rsplit(".", 1)[1].zfill(2)[-2:] if ip in lan else "",
                   probe=probe, namer=lambda ip: "", shake=unreachable, ask=lambda *a, **k: None,
                   get=unreachable, latency_samples=3, latency_interval=0.01)


LINUX_ADDR = [
    {"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"], "mtu": 65536, "operstate": "UNKNOWN",
     "address": "00:00:00:00:00:00", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8,
                                                     "scope": "host"}]},
    {"ifindex": 2, "ifname": "eth0", "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"], "mtu": 1500,
     "operstate": "UP", "address": "3c:52:82:11:22:33",
     "addr_info": [{"family": "inet", "local": "192.168.10.57", "prefixlen": 24, "scope": "global",
                    "dynamic": True},
                   {"family": "inet6", "local": "fe80::1", "prefixlen": 64, "scope": "link"}]},
    {"ifindex": 3, "ifname": "docker0", "flags": ["BROADCAST", "UP"], "mtu": 1500, "operstate": "DOWN",
     "address": "02:42:aa:bb:cc:dd", "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16,
                                                     "scope": "global"}]},
]
LINUX_ROUTES = [{"dst": "default", "gateway": "192.168.10.1", "dev": "eth0", "protocol": "dhcp", "metric": 100},
                {"dst": "192.168.10.0/24", "dev": "eth0", "protocol": "kernel", "scope": "link"}]
LINUX_FILES = {
    "/sys/class/net/eth0/operstate": "up\n", "/sys/class/net/eth0/carrier": "1\n",
    "/sys/class/net/eth0/speed": "1000\n", "/sys/class/net/eth0/duplex": "full\n",
    "/sys/class/net/eth0/device/uevent": "DRIVER=e1000e\nPCI_CLASS=20000\n",
    "/proc/net/wireless": "Inter-| sta-|   Quality\n face | tus | link\n",
    "/etc/resolv.conf": "nameserver 192.168.10.10\nnameserver 192.168.10.11\n",
    "/etc/os-release": 'PRETTY_NAME="Kali GNU/Linux Rolling"\nNAME="Kali GNU/Linux"\n',
    "/proc/sys/kernel/hostname": "kali-lab\n", "/etc/hosts": "127.0.0.1 localhost\n127.0.1.1 kali-lab\n"
                                                              "::1 ip6-localhost ip6-loopback\n",
    "/proc/uptime": "108000.12 400000.00\n",
}


def linux_reply(host, ms="0.512"):
    return f"64 bytes from {host}: icmp_seq=1 ttl=64 time={ms} ms\n"


class FakeLinuxRunner(Runner):
    """A fake Kali/Ubuntu machine. Commands are matched on their first words, like a tiny shell."""
    platform = "Linux"

    def __init__(self):
        self.addr = copy.deepcopy(LINUX_ADDR)
        self.routes = copy.deepcopy(LINUX_ROUTES)
        self.files = dict(LINUX_FILES)
        self.dead_ping: set = set()
        self.dead_dns: set = set()
        self.system_dns = True
        self.tcp = "open"
        self.offset = 0.01
        self.env = {"USER": "kali"}
        self.active_units = {"NetworkManager", "systemd-resolved", "ufw"}
        self.commands: list = []
        self.neigh = [{"dst": "192.168.10.1", "lladdr": "aa:bb:cc:00:00:01", "state": ["REACHABLE"]}]
        self.journal = ""

    def run(self, args, timeout=20, encoding=None):
        self.commands.append(args)
        exe, rest = args[0], args[1:]
        if exe == "ip":
            if "neigh" in rest:
                return CmdResult(0, json.dumps(self.neigh))
            if "addr" in rest:
                return CmdResult(0, json.dumps(self.addr))
            if "-6" in rest:
                return CmdResult(0, "[]")
            return CmdResult(0, json.dumps(self.routes))
        if exe == "ping":
            target, count = args[-1], int(args[args.index("-c") + 1])
            too_big = "-s" in args and int(args[args.index("-s") + 1]) > 1472
            if target in self.dead_ping or too_big:
                return CmdResult(1, f"--- {target} ping statistics ---\n{count} packets transmitted, 0 received\n")
            return CmdResult(0, linux_reply(target) * count)
        if exe == "traceroute":
            return CmdResult(0, "traceroute to 8.8.8.8, 5 hops max\n 1  192.168.10.1  0.512 ms\n"
                                " 2  100.64.0.1  8.1 ms\n")
        if exe == "uname":
            return CmdResult(0, "6.12.0-kali1-amd64\n")
        if exe == "systemctl":
            return CmdResult(0 if args[-1] in self.active_units else 3,
                             "active\n" if args[-1] in self.active_units else "inactive\n")
        if exe == "journalctl":
            return CmdResult(0, self.journal)
        if exe in ("gsettings", "nmcli", "iw"):
            return CmdResult(1, "", error="")
        return CmdResult(1, "", error=f"{exe} is not installed")

    def read_text(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]

    def hosts_path(self):
        return "/etc/hosts"

    def tcp_probe(self, host, port, timeout=3.0):
        return self.tcp

    def resolve(self, name):
        return (["23.1.2.3"], "") if self.system_dns else ([], "failed")

    def reverse_name(self, ip: str) -> str:
        return str(self.hostnames.get(ip, ""))

    def dns_query(self, server, name, timeout=2.5):
        from core.dnswire import Reply
        return None if server in self.dead_dns else Reply(0, ["23.1.2.3"])

    def ntp_offsets(self, server, samples=3):
        return [self.offset] * samples

    def env_vars(self):
        return dict(self.env)
