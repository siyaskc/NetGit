"""Runs the full 360-degree scan."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from .checks import ALL_CHECKS, CheckSpec, Context
from .models import CheckResult, ScanOptions, Status
from .runner import Runner
from .snapshot import Snapshot

# progress(completed, total, label, result_or_None); called from the scanning thread
ProgressCallback = Callable[[int, int, str, "CheckResult | None"], None]


@dataclass
class ScanReport:
    started: str
    duration_s: float
    system: dict
    results: list[CheckResult]
    snapshot: Snapshot = field(default_factory=Snapshot)
    cancelled: bool = False

    def counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Status}
        for item in self.results:
            counts[item.status.value] += 1
        return counts

    def get(self, check_id: str) -> CheckResult | None:
        return next((r for r in self.results if r.check_id == check_id), None)


def run_check(spec: CheckSpec, ctx: Context) -> CheckResult:
    start = time.monotonic()
    if spec.needs_snapshot and not ctx.snapshot.available:
        reason = next(iter(ctx.snapshot.errors), "no adapter data")
        outcome = CheckResult(Status.SKIP, f"Windows network data unavailable ({reason}).")
    else:
        try:
            outcome = spec.func(ctx)
        except Exception as exc:  # one broken check must never stop the scan
            outcome = CheckResult(Status.SKIP, f"Check could not complete: {exc}")
    outcome.check_id, outcome.title, outcome.layer = spec.check_id, spec.title, spec.layer.value
    outcome.duration_ms = int((time.monotonic() - start) * 1000)
    return outcome


class Scanner:
    def __init__(self, runner: Runner | None = None, checks: list[CheckSpec] | None = None,
                 workers: int = 4):
        self.runner = runner or Runner()
        self.checks = checks if checks is not None else ALL_CHECKS
        self.workers = max(1, workers)
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def scan(self, options: ScanOptions | None = None,
             progress: ProgressCallback | None = None) -> ScanReport:
        self._cancel.clear()
        started, clock = datetime.now().astimezone().isoformat(timespec="seconds"), time.monotonic()
        total = len(self.checks) + 1
        notify = progress or (lambda *args: None)
        notify(0, total, "Collecting network configuration", None)
        snapshot = Snapshot.collect(self.runner)
        ctx = Context(self.runner, snapshot, options or ScanOptions())
        notify(1, total, "Running diagnostics", None)
        done: dict[str, CheckResult] = {}
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {pool.submit(self._guarded, spec, ctx): spec for spec in self.checks}
            for count, future in enumerate(as_completed(futures), start=2):
                spec, outcome = futures[future], future.result()
                if outcome is not None:
                    done[spec.check_id] = outcome
                notify(count, total, spec.title, outcome)
        return ScanReport(
            started=started, duration_s=round(time.monotonic() - clock, 1),
            system=snapshot.header_info(), snapshot=snapshot,
            results=[done[s.check_id] for s in self.checks if s.check_id in done],
            cancelled=self._cancel.is_set(),
        )

    def _guarded(self, spec: CheckSpec, ctx: Context) -> CheckResult | None:
        return None if self._cancel.is_set() else run_check(spec, ctx)
