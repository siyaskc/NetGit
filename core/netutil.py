"""Pure helper functions: validation, quoting and output parsing."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_-]{1,63})*\.?$")
# 'time=14ms TTL=117' in English; the word and unit vary by Windows language.
_REPLY_TIME_RE = re.compile(r"[=<]\s*(\d+)\s*[^\d\s=]{0,4}\s+TTL=", re.IGNORECASE)
# Linux (iputils): '64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=14.2 ms'
_LINUX_REPLY_RE = re.compile(r"\bttl=\d+\s+time[=<]\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
_LINUX_HOP_RE = re.compile(r"^\s*(\d{1,2})\??:?\s+(.*)$")
_LINUX_TIME_RE = re.compile(r"(\d+(?:\.\d+)?)\s*ms\b")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_HOP_RE = re.compile(r"^\s*(\d{1,2})\s+(.*)$")
_HOP_TIME_RE = re.compile(r"<?(\d+)\s*(?:ms|\u043c\u0441|\u6beb\u79d2)")


def is_valid_target(value: str) -> bool:
    """True for a plain IP address or hostname. Rejects anything shell-like."""
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return "%" not in value
    except ValueError:
        return bool(_HOST_RE.match(value))


def ps_quote(value: str) -> str:
    """Quote a value as a PowerShell single-quoted literal."""
    # PowerShell also treats typographic single quotes as quote characters.
    escaped = re.sub(r"(['\u2018\u2019\u201a\u201b])", r"\1\1", str(value))
    return "'" + escaped.replace('"', "") + "'"


def is_apipa(ip: str) -> bool:
    return ip.startswith("169.254.")


def is_private_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return addr.is_private and not addr.is_loopback and not addr.is_link_local


def in_same_subnet(ip: str, prefix: int, other: str) -> bool:
    return ipaddress.ip_address(other) in ipaddress.ip_network(f"{ip}/{prefix}", strict=False)


def normalize_mac(mac: str) -> str:
    return (mac or "").upper().replace(":", "-")


def is_locally_administered(mac: str) -> bool:
    """The 0x02 bit of the first octet marks a software-assigned MAC."""
    try:
        return bool(int(normalize_mac(mac).split("-")[0], 16) & 0x02)
    except ValueError:
        return False


@dataclass
class PingStats:
    target: str
    sent: int
    times: list[float] = field(default_factory=list)

    @property
    def received(self) -> int:
        return len(self.times)

    @property
    def ok(self) -> bool:
        return bool(self.times)

    @property
    def loss_pct(self) -> int:
        return round(100 * (self.sent - self.received) / self.sent) if self.sent else 100

    @property
    def avg(self) -> float | None:
        return round(sum(self.times) / len(self.times), 1) if self.times else None

    @property
    def jitter(self) -> float | None:
        if len(self.times) < 2:
            return None
        diffs = [abs(b - a) for a, b in zip(self.times, self.times[1:])]
        return round(sum(diffs) / len(diffs), 1)

    def to_dict(self) -> dict:
        return {"target": self.target, "sent": self.sent, "received": self.received,
                "loss_pct": self.loss_pct, "avg_ms": self.avg, "jitter_ms": self.jitter,
                "max_ms": max(self.times) if self.times else None}


def parse_ping(output: str, target: str, sent: int) -> PingStats:
    times = [int(m.group(1)) for m in _REPLY_TIME_RE.finditer(output)]
    return PingStats(target, sent, times[:sent])


def parse_ping_linux(output: str, target: str, sent: int) -> PingStats:
    times = [float(m.group(1)) for m in _LINUX_REPLY_RE.finditer(output)]
    return PingStats(target, sent, times[:sent])


def linux_ping_args(target: str, count: int, timeout_ms: int, size: int | None, dont_fragment: bool) -> list[str]:
    args = ["ping", "-4", "-n", "-c", str(count), "-W", str(max(1, -(-timeout_ms // 1000))), "-i", "0.2"]
    if dont_fragment:
        args += ["-M", "do"]
    if size is not None:
        args += ["-s", str(size)]
    return args + [target]


def ping(runner, target: str, count: int = 4, timeout_ms: int = 1000,
         size: int | None = None, dont_fragment: bool = False) -> PingStats:
    if not is_valid_target(target):
        raise ValueError(f"invalid target: {target!r}")
    linux = getattr(runner, "platform", "Windows") == "Linux"
    if linux:
        args = linux_ping_args(target, count, timeout_ms, size, dont_fragment)
    else:
        args = ["ping.exe", "-4", "-n", str(count), "-w", str(timeout_ms)]
        if dont_fragment:
            args.append("-f")
        if size is not None:
            args += ["-l", str(size)]
        args.append(target)
    res = runner.run(args, timeout=count * (timeout_ms / 1000 + 1.2) + 5)
    if res.error and not res.timed_out:
        raise RuntimeError(f"ping could not run: {res.error}")
    if linux:
        denied = re.search(r"operation not permitted|permission denied|socket", res.stderr, re.IGNORECASE)
        if denied and not res.stdout.strip():
            raise RuntimeError("ping is not allowed for this user (needs root or the ping capability)")
        return parse_ping_linux(res.stdout, target, count)
    return parse_ping(res.stdout, target, count)


def parse_tracert(output: str) -> list[dict]:
    hops = []
    for line in output.splitlines():
        match = _HOP_RE.match(line)
        if not match:
            continue
        number, rest = int(match.group(1)), match.group(2)
        ips = _IPV4_RE.findall(rest)
        times = [int(t) for t in _HOP_TIME_RE.findall(rest)]
        if not times and "*" not in rest:
            continue
        hops.append({"hop": number, "ip": ips[-1] if ips else None,
                     "avg_ms": round(sum(times) / len(times), 1) if times else None})
    return hops


def parse_traceroute(output: str) -> list[dict]:
    """Hops from Linux `traceroute -n` or `tracepath -n` output."""
    hops = []
    for line in output.splitlines():
        match = _LINUX_HOP_RE.match(line)
        if not match:
            continue
        number, rest = int(match.group(1)), match.group(2)
        if "[LOCALHOST]" in rest or rest.startswith(("pmtu", "reached")):
            continue
        ips = _IPV4_RE.findall(rest)
        times = [float(t) for t in _LINUX_TIME_RE.findall(rest)]
        if not times and not ips and "*" not in rest and "no reply" not in rest:
            continue
        hops.append({"hop": number, "ip": ips[0] if ips else None,
                     "avg_ms": round(sum(times) / len(times), 1) if times else None})
    return hops
