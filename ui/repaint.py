"""Keeps minimize / restore / maximize from leaving black boxes on Windows.

Why they appeared: when a Tk window is minimized Windows reports a tiny size, and every <Configure> handler in
the app (the result list, the live chart) took that as a real resize and threw away and redrew its whole
canvas at that size. On restore the same happened again at full size. While the UI thread was busy redrawing,
the native child windows had nothing painted, so Windows showed them as solid black for a second or two.

What this does instead:
* a minimized (or implausibly tiny) window is *quiet*: handlers that would redraw return at once;
* restoring or maximizing schedules one debounced pass instead of one redraw per event;
* that pass lets Tk finish its own geometry first, makes sure no plain Tk surface still has a black background,
  then asks each page to repaint only if its size really changed.
"""
from __future__ import annotations

import tkinter

from . import theme as t

MIN_VISIBLE = 120            # a canvas narrower than this belongs to a minimized or unfinished window
BLACK = ("#000000", "black", "#000")
DELAY_MS = 60


def is_quiet(widget) -> bool:
    """True while redrawing would be wasted work: the window is minimized or reports a collapsed size."""
    try:
        top = widget.winfo_toplevel()
        return top.state() == "iconic" or top.winfo_width() < MIN_VISIBLE
    except tkinter.TclError:          # the widget is being destroyed
        return True


def sanitize(window) -> int:
    """Give any plain Tk canvas or frame whose background is black the page colour. Returns how many.

    Only exact tkinter.Canvas / tkinter.Frame objects are touched: CustomTkinter's own widgets paint their
    own colours."""
    fixed = 0
    stack = [window]
    while stack:
        widget = stack.pop()
        try:
            stack.extend(widget.winfo_children())
            if type(widget) in (tkinter.Canvas, tkinter.Frame) and str(widget.cget("bg")).lower() in BLACK:
                widget.configure(bg=t.BG)
                fixed += 1
        except tkinter.TclError:
            continue
    return fixed


class RepaintGuard:
    def __init__(self, window, delay: int = DELAY_MS):
        self.window, self.delay = window, delay
        self.minimized = False
        self.passes = 0                  # completed repaint passes (the tests count these)
        self.last_state = "normal"
        self._size = (0, 0)
        self._job = None
        self._callbacks: list = []
        window.bind("<Unmap>", self._unmapped, add="+")
        window.bind("<Map>", self._mapped, add="+")
        window.bind("<Configure>", self._configured, add="+")
        sanitize(window)

    def on_restore(self, callback) -> None:
        """Register something to call (no arguments) after the window is back on screen."""
        self._callbacks.append(callback)

    # -- events (only the top-level window's own; every child widget sends these too)
    def _unmapped(self, event) -> None:
        if event.widget is not self.window:
            return
        self.minimized = True
        self._cancel()                    # nothing to repaint while it is hidden

    def _mapped(self, event) -> None:
        if event.widget is not self.window:
            return
        self.minimized = False
        self.schedule()

    def _configured(self, event) -> None:
        if event.widget is not self.window or self.minimized:
            return
        try:
            state = self.window.state()
        except tkinter.TclError:
            return
        size = (event.width, event.height)
        if state != self.last_state or (self._size != (0, 0) and size != self._size and state == "zoomed"):
            self.last_state = state
            self.schedule()               # maximize or restore changed the geometry
        self._size = size

    # -- the pass
    def schedule(self) -> None:
        self._cancel()
        self._job = self.window.after(self.delay, self.repaint)

    def _cancel(self) -> None:
        if self._job is not None:
            try:
                self.window.after_cancel(self._job)
            except tkinter.TclError:
                pass
            self._job = None

    def repaint(self) -> bool:
        """One atomic pass. Skipped (False) if the window was minimized again in the meantime."""
        self._job = None
        try:
            if self.window.state() == "iconic":
                return False
            self.window.update_idletasks()               # let Tk finish geometry before anything draws
            sanitize(self.window)
            for callback in list(self._callbacks):
                callback()
            self.window.update_idletasks()
        except tkinter.TclError:
            return False
        self.passes += 1
        return True
