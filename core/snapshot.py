"""One-shot collection of the network configuration shared by all checks."""
from __future__ import annotations

import ipaddress
import os
import socket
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
        """Instant sub-10ms local hostname, OS, IP & adapter seed before slow CIM/PowerShell finishes."""
        hostname = os.environ.get("COMPUTERNAME") or socket.gethostname() or os.environ.get("HOSTNAME") or "This PC"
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

        local_ip = ""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.05)
                s.connect(("1.1.1.1", 80))
                local_ip = s.getsockname()[0]
        except OSError:
            try:
                cand = socket.gethostbyname(hostname)
                if cand and not cand.startswith("127."):
                    local_ip = cand
            except OSError:
                local_ip = ""

        adapter_hint = ""
        if system == "Linux":
            try:
                with open("/proc/net/route", encoding="utf-8", errors="replace") as f:
                    for line in f.read().splitlines()[1:]:
                        cols = line.split()
                        if len(cols) >= 2 and cols[1] == "00000000":
                            adapter_hint = cols[0]
                            break
            except OSError:
                pass
        if not adapter_hint:
            try:
                if hasattr(socket, "if_nameindex"):
                    names = [n for _, n in socket.if_nameindex() if n and not n.lower().startswith(("lo", "loopback"))]
                    if names:
                        adapter_hint = names[0]
            except OSError:
                pass

        return {
            "hostname": hostname,
            "os": os_label,
            "adapter": adapter_hint or ("Detecting interface..." if not local_ip else "Active Interface"),
            "local_ip": local_ip or "-",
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
