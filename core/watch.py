"""Watch Mode: continuous ping/jitter monitoring to catch intermittent drops."""
from __future__ import annotations

import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from .netutil import is_valid_target, ping
from .runner import IS_WINDOWS, Runner

_NETSTAT_BYTES_RE = re.compile(r"^\s*Bytes\s+(\d+)\s+(\d+)\s*$", re.MULTILINE | re.IGNORECASE)


def _read_interface_bytes(runner: Runner) -> tuple[int, int] | None:
    """Read total non-loopback RX/TX bytes without generating network traffic."""
    try:
        if getattr(runner, "platform", "Windows") == "Linux":
            if IS_WINDOWS:
                return None
            rx_tot = tx_tot = 0
            with open("/proc/net/dev", encoding="utf-8", errors="replace") as f:
                for line in f.read().splitlines()[2:]:
                    iface, sep, rest = line.partition(":")
                    if not sep or iface.strip().startswith("lo"):
                        continue
                    cols = rest.split()
                    if len(cols) >= 9:
                        rx_tot += int(cols[0])
                        tx_tot += int(cols[8])
            return (rx_tot, tx_tot) if (rx_tot or tx_tot) else None
        res = runner.run(["netstat.exe", "-e"], timeout=3)
        if not res.ran or res.returncode != 0 or not res.stdout:
            return None
        match = _NETSTAT_BYTES_RE.search(res.stdout)
        if match:
            return int(match.group(1)), int(match.group(2))
    except Exception:
        pass
    return None


@dataclass
class Sample:
    timestamp: str
    target: str
    latency_ms: int | None   # None means the reply was lost


@dataclass
class TargetStats:
    target: str
    sent: int = 0
    lost: int = 0
    drops: int = 0             # separate outage episodes
    total_ms: int = 0
    min_ms: int | None = None
    max_ms: int | None = None
    recent: deque = field(default_factory=lambda: deque(maxlen=120))
    _jitter_sum: int = 0
    _jitter_count: int = 0
    _last: int | None = None
    _down: bool = False

    def add(self, latency: int | None) -> None:
        self.sent += 1
        self.recent.append(latency)
        if latency is None:
            self.lost += 1
            if not self._down:
                self.drops += 1
            self._down, self._last = True, None
            return
        self._down = False
        self.total_ms += latency
        self.min_ms = latency if self.min_ms is None else min(self.min_ms, latency)
        self.max_ms = latency if self.max_ms is None else max(self.max_ms, latency)
        if self._last is not None:
            self._jitter_sum += abs(latency - self._last)
            self._jitter_count += 1
        self._last = latency

    @property
    def loss_pct(self) -> float:
        return round(100 * self.lost / self.sent, 1) if self.sent else 0.0

    @property
    def avg_ms(self) -> float | None:
        received = self.sent - self.lost
        return round(self.total_ms / received, 1) if received else None

    @property
    def jitter_ms(self) -> float | None:
        return round(self._jitter_sum / self._jitter_count, 1) if self._jitter_count else None


class WatchMonitor:
    """Pings each target once per interval on a background thread.

    Callbacks run on that thread; a Tk UI must marshal them with `after()`.
    """

    def __init__(self, targets: list[str], runner: Runner | None = None, interval: float = 1.0,
                 on_sample: Callable[[Sample, TargetStats], None] | None = None,
                 track_throughput: bool = False):
        targets = list(dict.fromkeys(t for t in targets if t))
        invalid = [t for t in targets if not is_valid_target(t)]
        if invalid or not targets:
            raise ValueError(f"invalid watch targets: {invalid or 'none supplied'}")
        self.runner = runner or Runner()
        self.interval = max(0.2, interval)
        self.on_sample = on_sample
        self.track_throughput = bool(track_throughput)
        self.stats = {t: TargetStats(t) for t in targets}
        self.events: deque[str] = deque(maxlen=500)
        self._last_bytes: tuple[int, int] | None = None
        self._last_bytes_ts: float = 0.0
        self.down_mbps: float | None = None
        self.up_mbps: float | None = None
        self.peak_down_mbps: float = 0.0
        self.speed_history: deque[dict] = deque(maxlen=60)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and not self._stop.is_set())

    def start(self) -> None:
        if self.running:
            return
        # a fresh event per run, so a previous thread can never be revived
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, args=(self._stop,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _sample_throughput(self) -> None:
        now = time.monotonic()
        counts = _read_interface_bytes(self.runner)
        if counts is None:
            return
        if self._last_bytes is not None and now > self._last_bytes_ts:
            dt = now - self._last_bytes_ts
            rx_diff = max(0, counts[0] - self._last_bytes[0])
            tx_diff = max(0, counts[1] - self._last_bytes[1])
            down = round((rx_diff * 8.0) / (dt * 1_000_000.0), 2)
            up = round((tx_diff * 8.0) / (dt * 1_000_000.0), 2)
            self.down_mbps = down
            self.up_mbps = up
            self.peak_down_mbps = max(self.peak_down_mbps, down)
            self.speed_history.append({"down_mbps": down, "up_mbps": up})
        self._last_bytes = counts
        self._last_bytes_ts = now

    def poll_once(self, stop: threading.Event | None = None) -> None:
        if self.track_throughput:
            self._sample_throughput()
        for target, stats in self.stats.items():
            if stop is not None and stop.is_set():
                return
            try:
                reply = ping(self.runner, target, count=1, timeout_ms=1000)
                latency = reply.times[0] if reply.ok else None
            except Exception:
                latency = None
            was_down = stats._down
            stats.add(latency)
            sample = Sample(datetime.now().strftime("%H:%M:%S"), target, latency)
            if latency is None and not was_down:
                self.events.append(f"{sample.timestamp}  DROP started: {target}")
            elif latency is not None and was_down:
                self.events.append(f"{sample.timestamp}  recovered: {target}")
            if self.on_sample:
                self.on_sample(sample, stats)

    def _loop(self, stop: threading.Event) -> None:
        while not stop.is_set():
            began = time.monotonic()
            self.poll_once(stop)
            stop.wait(max(0.0, self.interval - (time.monotonic() - began)))

    def verdict(self, gateway: str = "") -> str:
        """Plain-language reading of the collected statistics."""
        if not any(s.sent for s in self.stats.values()):
            return "No samples yet."
        lossy = [t for t, s in self.stats.items() if s.lost]
        if not lossy:
            return "Stable: no packet loss recorded."
        local = self.stats.get(gateway)
        if local and local.lost:
            return ("Drops include the local gateway: suspect the cable, Wi-Fi, switch port "
                    "or the gateway itself (some routers rate-limit ping).")
        if local and local.sent:
            return "Gateway stayed up while other targets dropped: suspect the WAN/ISP or upstream path."
        return f"Packet loss seen to: {', '.join(lossy)}."
