"""Check context and small helpers shared by check modules."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..models import CheckResult, Layer, ScanOptions, Status
from ..snapshot import Snapshot


@dataclass
class Context:
    runner: object
    snapshot: Snapshot
    options: ScanOptions


@dataclass(frozen=True)
class CheckSpec:
    check_id: str
    title: str
    layer: Layer
    func: Callable[[Context], CheckResult]
    needs_snapshot: bool = True


def result(status: Status, summary: str, **kwargs) -> CheckResult:
    return CheckResult(status=status, summary=summary, **kwargs)


def worst(*statuses: Status) -> Status:
    order = [Status.PASS, Status.INFO, Status.SKIP, Status.WARN, Status.FAIL]
    return max(statuses, key=order.index) if statuses else Status.PASS
