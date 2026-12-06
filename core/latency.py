"""Live latency and jitter: a short burst of paced pings to the gateway and the internet."""
from __future__ import annotations

from .models import CheckResult, Layer, Status
from .watch import WatchMonitor

SAMPLES = 15
INTERVAL = 0.5
INTERNET = ("1.1.1.1", "8.8.8.8")
GIVE_UP = 3          # samples without one reply before a target is dropped: each costs a full timeout


def _line(stats) -> str:
    if stats.avg_ms is None:
        return f"{stats.target}: no replies ({stats.sent} sent)"
    return (f"{stats.target}: {stats.avg_ms} ms average ({stats.min_ms}-{stats.max_ms} ms), "
            f"jitter {stats.jitter_ms or 0} ms, {stats.loss_pct}% loss")


def measure(runner, gateway: str, samples: int = SAMPLES, interval: float = INTERVAL,
            progress=lambda text, fraction: None, cancel=None) -> list[CheckResult]:
    targets = [t for t in (gateway, *INTERNET) if t]
    monitor = WatchMonitor(targets, runner)
    everything = dict(monitor.stats)
    for number in range(samples):
        if cancel is not None and cancel.is_set():
            break
        monitor.poll_once(cancel)
        live = "  ".join(f"{t} {s.recent[-1]} ms" if s.recent and s.recent[-1] is not None else f"{t} lost"
                         for t, s in monitor.stats.items())
        progress(f"Latency sample {number + 1}/{samples}: {live}", (number + 1) / samples)
        if number + 1 >= GIVE_UP:
            for target, item in list(monitor.stats.items()):
                if item.avg_ms is None:
                    del monitor.stats[target]
            if not monitor.stats:
                break
        if cancel is not None and number + 1 < samples:
            cancel.wait(interval)
    stats = everything
    details = [_line(s) for s in stats.values() if s.sent]
    facts = {"targets": {t: {"loss_pct": s.loss_pct, "avg_ms": s.avg_ms, "jitter_ms": s.jitter_ms}
                         for t, s in stats.items()}}
    answered = [s for s in stats.values() if s.avg_ms is not None]

    def make(status, summary, advice=""):
        return [CheckResult(status, summary, details=details, recommendation=advice, facts=facts,
                            fix_command=f"ping -n 50 {targets[0]}" if advice else "",
                            check_id="latency", title="Live Latency & Jitter", layer=Layer.IP.value)]

    if not answered:
        return make(Status.SKIP, "No target answered ping, so latency could not be measured.")
    problems = []
    for item in answered:       # targets that never answer may simply ignore ping
        local = item.target == gateway
        if item.loss_pct > 0:
            problems.append(f"{item.loss_pct}% loss to {item.target}")
        if (item.jitter_ms or 0) > (10 if local else 30):
            problems.append(f"{item.jitter_ms} ms jitter to {item.target}")
        if item.avg_ms > (20 if local else 150):
            problems.append(f"{item.avg_ms} ms average to {item.target}")
    if problems:
        return make(Status.WARN, f"Unstable or slow: {'; '.join(problems[:3])}.",
                    "Use Watch Mode to see when it happens. Gateway problems point to cabling or Wi-Fi; "
                    "internet-only problems point to the WAN or ISP.")
    return make(Status.PASS, f"Stable latency to {len(answered)} target(s) over {max(s.sent for s in answered)} "
                             "samples.")
