"""Eased mouse-wheel scrolling shared by every scrollable surface."""
from __future__ import annotations

import sys
import time

import customtkinter as ctk

NOTCH_PIXELS = 96        # distance for one wheel notch at 100% scaling
MAX_BOOST = 2.4
EASE = 0.30
FRAME_MS = 8


def wheel_delta(event) -> float:
    """Wheel movement in notches; positive scrolls down. Handles touchpads."""
    if getattr(event, "num", None) in (4, 5):          # X11
        return -1.0 if event.num == 4 else 1.0
    if sys.platform == "darwin":
        return -event.delta / 3
    return -event.delta / 120


class SmoothScroller:
    """Animates a canvas towards a target pixel offset, accelerating on fast spins."""

    def __init__(self, canvas, scaling=lambda: 1.0):
        self.canvas = canvas
        self.scaling = scaling
        self.target: float | None = None
        self.boost = 1.0
        self._last = 0.0
        self._job = None

    def _extent(self) -> tuple[float, float]:
        region = str(self.canvas.cget("scrollregion")).split()
        total = float(region[3]) - float(region[1]) if len(region) == 4 else 0.0
        return total, float(self.canvas.winfo_height())

    def offset(self) -> float:
        total, _ = self._extent()
        return self.canvas.yview()[0] * total

    def wheel(self, notches: float) -> None:
        total, view = self._extent()
        if total <= view:
            return
        now = time.monotonic()
        fast = now - self._last < 0.07 and abs(notches) >= 1
        self.boost = min(MAX_BOOST, self.boost + 0.28) if fast else 1.0
        self._last = now
        base = self.target if self.target is not None else self.offset()
        step = notches * NOTCH_PIXELS * self.scaling() * self.boost
        self.target = max(0.0, min(total - view, base + step))
        if self._job is None:
            self._tick()

    def _tick(self) -> None:
        self._job = None
        if self.target is None or not self.canvas.winfo_exists():
            return
        total, _ = self._extent()
        current = self.offset()
        gap = self.target - current
        if total <= 0 or abs(gap) < 1.0:
            if total > 0:
                self.canvas.yview_moveto(self.target / total)
            self.target = None
            return
        move = gap * EASE
        if abs(move) < 1.0:
            move = 1.0 if gap > 0 else -1.0
        self.canvas.yview_moveto((current + move) / total)
        self._job = self.canvas.after(FRAME_MS, self._tick)

    def stop(self) -> None:
        self.target = None
        if self._job is not None:
            self.canvas.after_cancel(self._job)
            self._job = None


class SmoothScrollableFrame(ctk.CTkScrollableFrame):
    """For pages with a handful of widgets. Long lists use ui.feed.Feed instead."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._parent_canvas.configure(yscrollincrement=1)
        self._smooth = SmoothScroller(self._parent_canvas,
                                      lambda: ctk.ScalingTracker.get_widget_scaling(self))

    def _mouse_wheel_all(self, event):
        if self.check_if_master_is_canvas(event.widget):
            self._smooth.wheel(wheel_delta(event))
