"""One-shot collection of the network configuration shared by all checks."""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
import sys
from dataclasses import dataclass, field
from typing import Any

from . import osinfo
from .netutil import is_apipa

SNAPSHOT_SCRIPT = r"""
$errors = @()
function Grab($name, [scriptblock]$block) {
  try { @(& $block) } catch { $script:errors += ($name + ': ' + $_.Exception.Message); @() }
}
$computer = Grab 'computer' {
  $os = Get-CimInstance Win32_OperatingSystem -Property Caption,BuildNumber -ErrorAction Stop
  $cs = Get-CimInstance Win32_ComputerSystem -Property Domain,PartOfDomain,UserName -ErrorAction Stop
  [pscustomobject]@{ hostname=$env:COMPUTERNAME; os=$os.Caption; build=$os.BuildNumber;
    domain=$cs.Domain; domain_joined=[bool]$cs.PartOfDomain; user=$cs.UserName }
}
$adapters = Grab 'adapters' {
  Get-NetAdapter -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ name=$_.Name; description=$_.InterfaceDescription; index=$_.ifIndex;
      status=('' + $_.Status); media_state=('' + $_.MediaConnectionState);
      media_type=('' + $_.PhysicalMediaType); speed_bps=[double]$_.ReceiveLinkSpeed;
      link_speed=('' + $_.LinkSpeed); full_duplex=$_.FullDuplex; mac=('' + $_.MacAddress);
      physical=[bool]$_.HardwareInterface; virtual=[bool]$_.Virtual; vlan=('' + $_.VlanID) }
  }
}
$ips = Grab 'ip_addresses' {
  Get-NetIPAddress -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ index=$_.InterfaceIndex; alias=$_.InterfaceAlias; address=$_.IPAddress;
      prefix=[int]$_.PrefixLength; family=('' + $_.AddressFamily); state=('' + $_.AddressState);
      origin=('' + $_.PrefixOrigin) }
  }
}
$interfaces = Grab 'ip_interfaces' {
  Get-NetIPInterface -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ index=$_.InterfaceIndex; family=('' + $_.AddressFamily);
      dhcp=('' + $_.Dhcp); mtu=[double]$_.NlMtu; metric=[int]$_.InterfaceMetric }
  }
}
$routes = Grab 'routes' {
  Get-NetRoute -ErrorAction Stop |
    Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -eq '::/0' } |
    ForEach-Object {
      [pscustomobject]@{ index=$_.InterfaceIndex; prefix=$_.DestinationPrefix;
        next_hop=$_.NextHop; metric=[int]$_.RouteMetric }
    }
}
$dns = Grab 'dns' {
  Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ index=$_.InterfaceIndex; servers=@($_.ServerAddresses) }
  }
}
$profiles = Grab 'profiles' {
  Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ index=$_.InterfaceIndex; name=$_.Name; category=('' + $_.NetworkCategory) }
  }
}
[pscustomobject]@{ computer=$computer; adapters=$adapters; ip_addresses=$ips;
  ip_interfaces=$interfaces; routes=$routes; dns=$dns; profiles=$profiles; errors=@($errors) } |
  ConvertTo-Json -Depth 6 -Compress
"""


def as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _format_speed(bps: int) -> str:
    if bps <= 0 or bps >= 10_000_000_000_000:
        return ""
    if bps >= 1_000_000_000:
        gbps = bps / 1_000_000_000
        return f"{int(gbps) if gbps.is_integer() else round(gbps, 1)} Gbps"
    if bps >= 1_000_000:
        return f"{round(bps / 1_000_000)} Mbps"
    return f"{round(bps / 1_000)} Kbps"


def _win_fast_network_seed() -> dict[str, Any] | None:
    """Resolve active friendly adapter, IPv4, gateway, DNS, and MTU in <10 ms via iphlpapi.dll."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        import ctypes.wintypes as w

        iphlp = ctypes.WinDLL("iphlpapi")

        class _SockAddrIn(ctypes.Structure):
            _fields_ = [
                ("sin_family", ctypes.c_ushort),
                ("sin_port", ctypes.c_ushort),
                ("sin_addr", ctypes.c_ubyte * 4),
                ("sin_zero", ctypes.c_char * 8),
            ]

        class _SocketAddress(ctypes.Structure):
            _fields_ = [
                ("lpSockaddr", ctypes.POINTER(_SockAddrIn)),
                ("iSockaddrLength", ctypes.c_int),
            ]

        class _UnicastAddr(ctypes.Structure):
            pass

        _UnicastAddr._fields_ = [
            ("Length", w.ULONG),
            ("Flags", w.DWORD),
            ("Next", ctypes.POINTER(_UnicastAddr)),
            ("Address", _SocketAddress),
            ("PrefixOrigin", ctypes.c_int),
            ("SuffixOrigin", ctypes.c_int),
            ("DadState", ctypes.c_int),
            ("ValidLifetime", w.ULONG),
            ("PreferredLifetime", w.ULONG),
            ("LeaseLifetime", w.ULONG),
            ("OnLinkPrefixLength", ctypes.c_ubyte),
        ]

        class _DnsAddr(ctypes.Structure):
            pass

        _DnsAddr._fields_ = [
            ("Length", w.ULONG),
            ("Reserved", w.DWORD),
            ("Next", ctypes.POINTER(_DnsAddr)),
            ("Address", _SocketAddress),
        ]

        class _GwAddr(ctypes.Structure):
            pass

        _GwAddr._fields_ = [
            ("Length", w.ULONG),
            ("Reserved", w.DWORD),
            ("Next", ctypes.POINTER(_GwAddr)),
            ("Address", _SocketAddress),
        ]

        class _AdapterAddresses(ctypes.Structure):
            pass

        _AdapterAddresses._fields_ = [
            ("Length", w.ULONG),
            ("IfIndex", w.DWORD),
            ("Next", ctypes.POINTER(_AdapterAddresses)),
            ("AdapterName", ctypes.c_char_p),
            ("FirstUnicastAddress", ctypes.POINTER(_UnicastAddr)),
            ("FirstAnycastAddress", ctypes.c_void_p),
            ("FirstMulticastAddress", ctypes.c_void_p),
            ("FirstDnsServerAddress", ctypes.POINTER(_DnsAddr)),
            ("DnsSuffix", ctypes.c_wchar_p),
            ("Description", ctypes.c_wchar_p),
            ("FriendlyName", ctypes.c_wchar_p),
            ("PhysicalAddress", ctypes.c_ubyte * 8),
            ("PhysicalAddressLength", w.DWORD),
            ("Flags", w.DWORD),
            ("Mtu", w.ULONG),
            ("IfType", w.DWORD),
            ("OperStatus", ctypes.c_int),
            ("Ipv6IfIndex", w.DWORD),
            ("ZoneIndices", w.ULONG * 16),
            ("FirstPrefix", ctypes.c_void_p),
            ("TransmitLinkSpeed", ctypes.c_uint64),
            ("ReceiveLinkSpeed", ctypes.c_uint64),
            ("FirstWinsServerAddress", ctypes.c_void_p),
            ("FirstGatewayAddress", ctypes.POINTER(_GwAddr)),
        ]

        def _sa_ip(sa: _SocketAddress) -> str:
            if not sa.lpSockaddr or sa.lpSockaddr.contents.sin_family != 2:
                return ""
            return socket.inet_ntoa(bytes(sa.lpSockaddr.contents.sin_addr))

        best_idx = w.DWORD(0)
        try:
            dest_addr = struct.unpack("<I", socket.inet_aton("1.1.1.1"))[0]
            if iphlp.GetBestInterface(dest_addr, ctypes.byref(best_idx)) != 0:
                best_idx = w.DWORD(0)
        except Exception:
            best_idx = w.DWORD(0)

        sz = w.ULONG(32768)
        buf = ctypes.create_string_buffer(sz.value)
        rc = iphlp.GetAdaptersAddresses(
            2, 0x80, None, ctypes.cast(buf, ctypes.POINTER(_AdapterAddresses)), ctypes.byref(sz)
        )
        if rc == 111:
            buf = ctypes.create_string_buffer(sz.value)
            rc = iphlp.GetAdaptersAddresses(
                2, 0x80, None, ctypes.cast(buf, ctypes.POINTER(_AdapterAddresses)), ctypes.byref(sz)
            )
        if rc != 0:
            return None

        candidates: list[tuple[int, dict[str, Any]]] = []
        cur = ctypes.cast(buf, ctypes.POINTER(_AdapterAddresses))
        while cur:
            a = cur.contents
            cur = a.Next
            # OperStatus == 1 (Up), skip software loopback IfType == 24
            if a.OperStatus != 1 or a.IfType == 24:
                continue
            ips: list[tuple[str, int]] = []
            u = a.FirstUnicastAddress
            while u:
                ip = _sa_ip(u.contents.Address)
                if ip and not ip.startswith("127."):
                    ips.append((ip, int(u.contents.OnLinkPrefixLength or 0)))
                u = u.contents.Next
            gws: list[str] = []
            g = a.FirstGatewayAddress
            while g:
                gw = _sa_ip(g.contents.Address)
                if gw and gw != "0.0.0.0":
                    gws.append(gw)
                g = g.contents.Next
            dnss: list[str] = []
            d = a.FirstDnsServerAddress
            while d:
                dn = _sa_ip(d.contents.Address)
                if dn:
                    dnss.append(dn)
                d = d.contents.Next
            routable = [item for item in ips if not is_apipa(item[0])]
            chosen_ip, prefix = (routable or ips or [("", 0)])[0]
            if not chosen_ip:
                continue
            subnet = ""
            if prefix:
                try:
                    subnet = str(ipaddress.ip_network(f"{chosen_ip}/{prefix}", strict=False))
                except ValueError:
                    subnet = ""
            name = (a.FriendlyName or a.Description or "").strip()
            score = 0
            if best_idx.value and int(a.IfIndex) == int(best_idx.value):
                score += 100
            if gws:
                score += 40
            if routable:
                score += 20
            low = f"{name} {a.Description or ''}".lower()
            if any(v in low for v in ("vmware", "virtualbox", "hyper-v", "vethernet", "loopback", "tunnel", "teredo")):
                score -= 25
            candidates.append((score, {
                "adapter": name or "Active Interface",
                "local_ip": chosen_ip,
                "gateway": gws[0] if gws else "",
                "dns_servers": dnss,
                "subnet": subnet,
                "mtu": int(a.Mtu) if a.Mtu else "",
                "link_speed": _format_speed(int(a.ReceiveLinkSpeed or 0)),
            }))
        if candidates:
            candidates.sort(key=lambda item: item[0], reverse=True)
            return candidates[0][1]
    except Exception:
        return None
    return None


def _linux_fast_network_seed() -> dict[str, Any]:
    """Read Linux default route, adapter, DNS, and active IPv4 without DNS timeouts."""
    adapter = ""
    gateway = ""
    dnss: list[str] = []
    try:
        with open("/proc/net/route", encoding="utf-8", errors="replace") as f:
            for line in f.read().splitlines()[1:]:
                cols = line.split()
                if len(cols) >= 3 and cols[1] == "00000000":
                    adapter = cols[0]
                    try:
                        gw = socket.inet_ntoa(struct.pack("<I", int(cols[2], 16)))
                        if gw != "0.0.0.0":
                            gateway = gw
                    except Exception:
                        pass
                    break
    except OSError:
        pass
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
            for line in f.read().splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and ":" not in parts[1]:
                    dnss.append(parts[1])
    except OSError:
        pass
    local_ip = ""
    if adapter and os.name == "posix":
        try:
            import fcntl
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                req = struct.pack("256s", adapter.encode("utf-8")[:15])
                res = fcntl.ioctl(s.fileno(), 0x8915, req)  # SIOCGIFADDR
                local_ip = socket.inet_ntoa(res[20:24])
        except Exception:
            local_ip = ""
    if not local_ip:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.05)
                s.connect((gateway or "1.1.1.1", 80))
                cand = s.getsockname()[0]
                if cand and not cand.startswith("127."):
                    local_ip = cand
        except OSError:
            local_ip = ""
    if not adapter:
        try:
            if hasattr(socket, "if_nameindex"):
                names = [n for _, n in socket.if_nameindex() if n and not n.lower().startswith(("lo", "loopback"))]
                if names:
                    adapter = names[0]
        except OSError:
            pass
    return {
        "adapter": adapter or ("Standby" if not local_ip else "Active Interface"),
        "local_ip": local_ip,
        "gateway": gateway,
        "dns_servers": dnss[:4],
    }


@dataclass
class Snapshot:
    computer: dict = field(default_factory=dict)
    adapters: list = field(default_factory=list)
    ip_addresses: list = field(default_factory=list)
    ip_interfaces: list = field(default_factory=list)
    routes: list = field(default_factory=list)
    dns: list = field(default_factory=list)
    profiles: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @classmethod
    def from_raw(cls, raw: dict) -> "Snapshot":
        computer = as_list(raw.get("computer"))
        return cls(
            computer=computer[0] if computer else {},
            **{key: as_list(raw.get(key)) for key in (
                "adapters", "ip_addresses", "ip_interfaces", "routes", "dns", "profiles", "errors")},
        )

    @classmethod
    def fast_header_info(cls, system: str = osinfo.SYSTEM) -> dict[str, Any]:
        """Instant non-blocking local hostname, OS, IP, gateway, DNS & adapter seed before CIM finishes."""
        hostname = (
            os.environ.get("COMPUTERNAME")
            or os.environ.get("HOSTNAME")
            or socket.gethostname()
            or "This PC"
        )
        os_label = system
        if system == "Windows":
            try:
                winver = sys.getwindowsversion()
                os_label = f"Windows {'11' if winver.build >= 22000 else '10'}"
                import winreg
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                    prod = str(winreg.QueryValueEx(k, "ProductName")[0] or "").strip()
                    if winver.build >= 22000 and "Windows 10" in prod:
                        prod = prod.replace("Windows 10", "Windows 11")
                    if prod:
                        os_label = prod
            except Exception:
                pass
        elif system == "Linux":
            try:
                with open("/etc/os-release", encoding="utf-8", errors="replace") as f:
                    os_label = osinfo.parse_os_release(f.read())
            except OSError:
                os_label = "Linux"

        win_seed = _win_fast_network_seed() if system == "Windows" and os.name == "nt" else None
        if win_seed is not None:
            return {
                "hostname": hostname,
                "os": os_label,
                "adapter": win_seed["adapter"] or "Active Interface",
                "local_ip": win_seed["local_ip"] or "-",
                "gateway": win_seed["gateway"] or "",
                "subnet": win_seed["subnet"] or "",
                "dns_servers": list(win_seed["dns_servers"] or []),
                "mtu": win_seed["mtu"],
                "link_speed": win_seed["link_speed"] or "",
            }

        if system == "Linux":
            lin_seed = _linux_fast_network_seed()
            return {
                "hostname": hostname,
                "os": os_label,
                "adapter": lin_seed["adapter"] or "Primary Adapter",
                "local_ip": lin_seed["local_ip"] or "-",
                "gateway": lin_seed["gateway"] or "",
                "subnet": "",
                "dns_servers": list(lin_seed["dns_servers"] or []),
                "mtu": "",
                "link_speed": "",
            }

        local_ip = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.05)
                s.connect(("1.1.1.1", 80))
                cand = s.getsockname()[0]
                if cand and not cand.startswith("127."):
                    local_ip = cand
        except OSError:
            local_ip = ""

        return {
            "hostname": hostname,
            "os": os_label,
            "adapter": "Active Interface" if local_ip else "Offline",
            "local_ip": local_ip or "-",
            "gateway": "",
            "subnet": "",
            "dns_servers": [],
            "mtu": "",
            "link_speed": "",
        }

    @classmethod
    def collect(cls, runner) -> "Snapshot":
        try:
            if getattr(runner, "platform", "Windows") == "Linux":
                from . import linux_net
                return cls.from_raw(linux_net.collect(runner))
            return cls.from_raw(runner.ps_json(SNAPSHOT_SCRIPT, timeout=45))
        except Exception as exc:  # recorded and surfaced by every dependent check
            return cls(errors=[f"snapshot: {exc}"])

    @property
    def available(self) -> bool:
        return bool(self.adapters)

    def adapter(self, index) -> dict | None:
        return next((a for a in self.adapters if a.get("index") == index), None)

    def up_adapters(self) -> list:
        return [a for a in self.adapters if a.get("status") == "Up"]

    def physical_adapters(self) -> list:
        return [a for a in self.adapters if a.get("physical") and not a.get("virtual")]

    @staticmethod
    def is_wireless(adapter: dict) -> bool:
        return "802.11" in (adapter.get("media_type") or "")

    def interface(self, index, family: str = "IPv4") -> dict:
        return next((i for i in self.ip_interfaces
                     if i.get("index") == index and i.get("family") == family), {})

    def addresses(self, index, family: str = "IPv4") -> list:
        return [a for a in self.ip_addresses
                if a.get("index") == index and a.get("family") == family]

    def _ranked_default_routes(self) -> list:
        routes = [r for r in self.routes
                  if r.get("prefix") == "0.0.0.0/0" and r.get("next_hop") not in (None, "", "0.0.0.0")]
        return sorted(routes, key=lambda r: r.get("metric", 0)
                      + self.interface(r.get("index")).get("metric", 0))

    @property
    def active_adapter(self) -> dict | None:
        """Adapter carrying LAN traffic: best physical default route first."""
        routed = [self.adapter(r.get("index")) for r in self._ranked_default_routes()]
        routed = [a for a in routed if a and a.get("status") == "Up"]
        for candidates in ([a for a in routed if a.get("physical")], routed):
            if candidates:
                return candidates[0]
        up = [a for a in self.physical_adapters() if a.get("status") == "Up"]
        return up[0] if up else None

    @property
    def local_ip(self) -> str:
        adapter = self.active_adapter
        if not adapter:
            return ""
        addresses = [a.get("address", "") for a in self.addresses(adapter.get("index"))]
        routable = [a for a in addresses if a and not is_apipa(a)]
        return (routable or addresses or [""])[0]

    @property
    def local_subnet(self) -> str:
        """CIDR of the active IPv4 network, e.g. 192.168.1.0/24."""
        adapter = self.active_adapter
        if not adapter:
            return ""
        for item in self.addresses(adapter.get("index")):
            address, prefix = item.get("address", ""), item.get("prefix")
            if address == self.local_ip and prefix and not is_apipa(address):
                try:
                    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
                except ValueError:
                    return ""
        return ""

    @property
    def gateway(self) -> str:
        adapter = self.active_adapter
        if not adapter:
            return ""
        for route in self._ranked_default_routes():
            if route.get("index") == adapter.get("index"):
                return route.get("next_hop", "")
        return ""

    @property
    def dns_servers(self) -> list[str]:
        adapter = self.active_adapter
        if not adapter:
            return []
        for entry in self.dns:
            if entry.get("index") == adapter.get("index"):
                return [s for s in as_list(entry.get("servers")) if s]
        return []

    def header_info(self) -> dict:
        """Values for the UI top header."""
        adapter = self.active_adapter
        return {"hostname": self.computer.get("hostname", "Unknown"),
                "os": self.computer.get("os", "Unknown"),
                "adapter": adapter.get("name") if adapter else "None",
                "local_ip": self.local_ip or "None"}
