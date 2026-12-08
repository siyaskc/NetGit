"""A scrollable list drawn on one canvas.

Nested CustomTkinter frames create hundreds of native windows that Windows must
move and repaint on every scroll step. Here a whole result list is a single
native window, so scrolling only shifts drawing items.
"""
from __future__ import annotations

import tkinter

import customtkinter as ctk

from PIL import ImageTk

from . import glass, repaint
from . import theme as t
from .paint import Painter
from .scrolling import SmoothScroller, wheel_delta

BATCH = 6          # blocks drawn per event-loop turn after the first screenful
SIDE = 24
TOP = 2


class Feed(ctk.CTkFrame):
    def __init__(self, master):
        super().__init__(master, fg_color=t.BG, corner_radius=0)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.canvas = tkinter.Canvas(self, bg=t.BG, highlightthickness=0, bd=0, yscrollincrement=1,
                                     width=10, height=10)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        self.bar = ctk.CTkScrollbar(self, command=self._scrollbar, width=14, fg_color=t.BG,
                                    button_color=t.BORDER_STRONG, button_hover_color=t.MUTED)
        self.bar.grid(row=0, column=1, sticky="ns", padx=(0, 2))
        self.canvas.configure(yscrollcommand=self.bar.set)
        self.painter = Painter(self.canvas)
        self._glow = None            # keeps the PhotoImage alive
        self.scroller = SmoothScroller(self.canvas, self._scale)
        self.blocks: list = []
        self.pending = False
        self.hovered = None
        self._width = 0
        self._token = 0
        self._serial = 0
        self._resize_job = None
        self.canvas.bind("<Configure>", self._configured)
        for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            self.canvas.bind(sequence, lambda e: self.scroller.wheel(wheel_delta(e)))
        self.canvas.bind("<Button-1>", self._click)
        self.canvas.bind("<Motion>", self._motion)
        self.canvas.bind("<Leave>", lambda _: self.set_hover(None))

    # -- public API
    def set_blocks(self, blocks: list, keep_position: bool = False) -> None:
        self.blocks = list(blocks)
        self.render(keep_position)

    def render(self, keep_position: bool = False) -> None:
        offset = self.scroller.offset() if keep_position else 0.0
        self.scroller.stop()
        self._token += 1
        self.canvas.delete("all")
        self.painter.reset(self._scale())
        self._width = self.canvas.winfo_width()
        self._draw_glow()
        self.hovered = None
        for block in self.blocks:
            block.height = 0
            block.tag = ""
            block.hover = False
        self.pending = True
        self._draw_batch(self._token, 0, TOP, offset)

    def toggle(self, block) -> None:
        block.expanded = not block.expanded
        self.redraw(block)

    def redraw(self, block) -> None:
        """Repaint one block and slide the ones below it; the rest is untouched."""
        if block not in self.blocks or not block.tag:
            return
        old = block.height
        self.canvas.delete(block.tag)
        self._paint(block)
        delta = block.height - old
        if delta:
            for later in self.blocks[self.blocks.index(block) + 1:]:
                if later.tag:
                    self.canvas.move(later.tag, 0, self.painter.px(later.y + delta) - self.painter.px(later.y))
                    later.y += delta
            self._update_region()

    def copy(self, block, name: str, value: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(value)
        block.copied = name
        self.redraw(block)

        def restore():
            if self.winfo_exists() and block.copied == name:
                block.copied = ""
                self.redraw(block)
        self.after(1600, restore)

    def set_hover(self, block) -> None:
        """Highlight one card; only it and the previous one are repainted."""
        if block is not None and not block.hoverable:
            block = None
        if block is self.hovered:
            return
        previous, self.hovered = self.hovered, block
        for item, state in ((previous, False), (block, True)):
            if item is not None:
                item.hover = state
                self.redraw(item)

    def invoke(self, block, name: str) -> None:
        """Run a block's named click region (used by tests and keyboard shortcuts)."""
        next(r for r in block.regions if r[4] == name)[5]()

    def to_top(self) -> None:
        self.scroller.stop()
        self.canvas.yview_moveto(0)

    # -- internals
    def _draw_glow(self) -> None:
        """Soft light behind the first screen. One opaque image at the very bottom of the drawing order."""
        self._glow = None
        if not glass.effects_enabled():
            return
        try:
            width = max(self._width, 200)
            image = glass.glow(width, self.painter.px(glass.GLOW_HEIGHT))
            self._glow = ImageTk.PhotoImage(image, master=self.canvas)
            self.canvas.create_image(0, 0, image=self._glow, anchor="nw", tags="glow")
        except Exception:            # decoration only: a failure must never stop the list from drawing
            self._glow = None

    def _scale(self) -> float:
        return ctk.ScalingTracker.get_widget_scaling(self)

    def _logical_width(self) -> float:
        width = self._width if self._width > 50 else 900
        return width / self.painter.scale - SIDE - 8

    def _paint(self, block) -> None:
        if not block.tag:
            self._serial += 1
            block.tag = f"block{self._serial}"
        p = self.painter
        p.ox, p.oy, p.tag = SIDE, block.y, block.tag
        block.regions = []
        block.height = block.draw(p, self, self._logical_width())

    def _draw_batch(self, token: int, start: int, y: float, offset: float) -> None:
        if token != self._token or not self.winfo_exists():
            return
        end = min(len(self.blocks), start + BATCH)
        for block in self.blocks[start:end]:
            block.y = y
            self._paint(block)
            y += block.height
        self._update_region()
        if end < len(self.blocks):
            self.after(1, self._draw_batch, token, end, y, offset)
            return
        self.pending = False
        if offset:
            total = float(str(self.canvas.cget("scrollregion")).split()[3])
            self.canvas.yview_moveto(offset / total if total else 0)

    def _update_region(self) -> None:
        drawn = [b for b in self.blocks if b.tag]
        bottom = self.painter.px(drawn[-1].y + drawn[-1].height + 12) if drawn else 0
        view = self.canvas.winfo_height()
        self.canvas.configure(scrollregion=(0, 0, max(self._width, 1), max(bottom, view)))
        fits = bottom <= view
        # hide the thumb by colour, so the content width (and layout) never changes
        self.bar.configure(button_color=t.BG if fits else t.BORDER_STRONG,
                           button_hover_color=t.BG if fits else t.MUTED)
        if fits:
            self.canvas.yview_moveto(0)

    def _scrollbar(self, *args) -> None:
        self.scroller.stop()
        self.canvas.yview(*args)

    def _configured(self, event) -> None:
        if repaint.is_quiet(self):
            return              # minimized: Windows reports a tiny size; redrawing for it causes black boxes
        if abs(event.width - self._width) < 4 and abs(self._scale() - self.painter.scale) < 0.01:
            self._update_region()
            return
        if self._resize_job:
            self.after_cancel(self._resize_job)
        self._resize_job = self.after(70, self._resized)

    def sync(self) -> None:
        """After a restore: redraw only if the width really changed, otherwise just refresh the scroll area."""
        if repaint.is_quiet(self):
            return
        if abs(self.canvas.winfo_width() - self._width) >= 4 or abs(self._scale() - self.painter.scale) >= 0.01:
            self._resized()
        else:
            self._update_region()

    def _resized(self) -> None:
        self._resize_job = None
        self.render(keep_position=True)

    def _hit(self, event):
        x = self.canvas.canvasx(event.x) / self.painter.scale - SIDE
        y = self.canvas.canvasy(event.y) / self.painter.scale
        for block in self.blocks:
            if block.tag and block.y <= y < block.y + block.height:
                for x1, y1, x2, y2, _name, action in reversed(block.regions):
                    if x1 <= x <= x2 and y1 <= y - block.y <= y2:
                        return action
        return None

    def _click(self, event) -> None:
        action = self._hit(event)
        if action:
            action()

    def _under(self, event):
        y = self.canvas.canvasy(event.y) / self.painter.scale
        return next((b for b in self.blocks if b.tag and b.y <= y < b.y + b.height), None)

    def _motion(self, event) -> None:
        self.set_hover(self._under(event))
        cursor = "hand2" if self._hit(event) else ""
        if self.canvas.cget("cursor") != cursor:
            self.canvas.configure(cursor=cursor)
