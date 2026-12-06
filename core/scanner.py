"""Runs the full 360-degree scan."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from .checks import ALL_CHECKS, CheckSpec, Context
from .models import CheckResult, Layer, ScanOptions, Status
from .runner import Runner
from .snapshot import Snapshot

# progress(completed, total, label, result_or_None); called from the scanning thread
ProgressCallback = Callable[[int, int, str, "CheckResult | None"], None]
STAGE_UNITS = 6        # progress weight of one extra engine, in checks
LAYER_ORDER = {layer.value: number for number, layer in enumerate(Layer)}


class Cancelled(Exception):
    """Raised inside a stage to abandon it."""


@dataclass(frozen=True)
class Stage:
    """An engine that runs on its own after the core checks, so it cannot distort their timings.

    run(context, progress(text, fraction), cancel_event) returns a list of CheckResult.
    """
    stage_id: str
    title: str
    layer: Layer
    run: Callable


@dataclass
class ScanReport:
    started: str
    duration_s: float
    system: dict
    results: list[CheckResult]
    snapshot: Snapshot = field(default_factory=Snapshot)
    cancelled: bool = False
    profile: list = field(default_factory=list)       # labels of the modules that were chosen
    unselected: list = field(default_factory=list)    # core check ids left out on purpose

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
        outcome = CheckResult(Status.SKIP, f"Network data unavailable ({reason}).")
    else:
        try:
            outcome = spec.func(ctx)
        except Exception as exc:  # one broken check must never stop the scan
            outcome = CheckResult(Status.SKIP, f"Check could not complete: {exc}")
    outcome.check_id, outcome.layer = spec.check_id, spec.layer.value
    outcome.title = spec.title_for(ctx.platform)
    outcome.facts = {**outcome.facts, "platform": ctx.platform}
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

    def scan(self, options: ScanOptions | None = None, progress: ProgressCallback | None = None,
             checks: list[CheckSpec] | None = None, stages: list[Stage] = (),
             profile: list[str] = ()) -> ScanReport:
        self._cancel.clear()
        started, clock = datetime.now().astimezone().isoformat(timespec="seconds"), time.monotonic()
        checks = self.checks if checks is None else checks
        total = len(checks) + 1 + STAGE_UNITS * len(stages)
        notify = progress or (lambda *args: None)
        notify(0, total, "Collecting network configuration", None)
        snapshot = Snapshot.collect(self.runner)
        ctx = Context(self.runner, snapshot, options or ScanOptions())
        notify(1, total, "Running diagnostics", None)
        done: dict[str, CheckResult] = {}
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {pool.submit(self._guarded, spec, ctx): spec for spec in checks}
            for count, future in enumerate(as_completed(futures), start=2):
                spec, outcome = futures[future], future.result()
                if outcome is not None:
                    done[spec.check_id] = outcome
                notify(count, total, spec.title_for(ctx.platform), outcome)
        results = [done[s.check_id] for s in checks if s.check_id in done]
        base = len(checks) + 1
        for stage in stages:
            if self._cancel.is_set():
                break
            results += self._run_stage(stage, ctx, lambda text, fraction, base=base: notify(
                base + int(STAGE_UNITS * min(max(fraction, 0.0), 1.0)), total, text, None))
            base += STAGE_UNITS
            notify(base, total, stage.title, None)
        results.sort(key=lambda r: LAYER_ORDER.get(r.layer, len(LAYER_ORDER)))    # stable within a layer
        ran = {s.check_id for s in checks}
        return ScanReport(
            started=started, duration_s=round(time.monotonic() - clock, 1),
            system=snapshot.header_info(), snapshot=snapshot, results=results,
            cancelled=self._cancel.is_set(), profile=list(profile),
            unselected=[s.check_id for s in self.checks if s.check_id not in ran],
        )

    def _run_stage(self, stage: Stage, ctx: Context, progress) -> list[CheckResult]:
        begun = time.monotonic()
        try:
            progress(stage.title, 0.0)
            results = stage.run(ctx, progress, self._cancel)
        except Cancelled:
            return []
        except Exception as exc:  # one broken engine must never stop the scan
            results = [CheckResult(Status.SKIP, f"Check could not complete: {exc}", check_id=stage.stage_id,
                                   title=stage.title, layer=stage.layer.value)]
        for item in results:
            item.duration_ms = item.duration_ms or int((time.monotonic() - begun) * 1000)
        return results

    def _guarded(self, spec: CheckSpec, ctx: Context) -> CheckResult | None:
        return None if self._cancel.is_set() else run_check(spec, ctx)
