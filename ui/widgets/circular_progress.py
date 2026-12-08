"""An anti-aliased circular progress ring that sweeps smoothly between values.

The ring is drawn with Pillow at 4x size and scaled down, so its edges and round caps are smooth (Tk's own
arcs are not anti-aliased). The track is rendered once; each animation frame only draws the arc. Frames are
paced with `after(16)` (about 60 per second) and stop as soon as the ring has caught up, so an idle ring
costs nothing. While the window is minimized the animation pauses and resumes on restore.
"""
from __future__ import annotations

import tkinter
from functools import lru_cache

from PIL import Image, ImageDraw, ImageTk

from .. import repaint
from .. import theme as t

SUPERSAMPLE = 4
FRAME_MS = 16
EASE = 0.18              # fraction of the remaining distance covered per frame
SETTLED = 0.002          # closer than this to the target: snap and stop animating


def _rgb(color: str) -> tuple[int, int, int]:
    return tuple(int(color[i:i + 2], 16) for i in (1, 3, 5))


@lru_cache(maxsize=16)
def track_image(size: int, thickness: int, track: str, face: str) -> Image.Image:
    """The soft ring the arc runs over, with a faint inner disc. Opaque, pre-blended on the card colour."""
    big = size * SUPERSAMPLE
    image = Image.new("RGB", (big, big), face)
    draw = ImageDraw.Draw(image)
    pad = thickness * SUPERSAMPLE // 2
    draw.ellipse([pad, pad, big - pad - 1, big - pad - 1], outline=track, width=thickness * SUPERSAMPLE)
    return image


def arc_image(size: int, thickness: int, fraction: float, base: Image.Image, color: str) -> Image.Image:
    """The ring at `fraction` (0..1) from 12 o'clock clockwise, with round caps, scaled down to `size`."""
    import math
    big = size * SUPERSAMPLE
    image = base.copy()
    fraction = min(max(fraction, 0.0), 1.0)
    if fraction > 0.001:
        draw = ImageDraw.Draw(image)
        width = thickness * SUPERSAMPLE
        pad = width // 2
        box = [pad, pad, big - pad - 1, big - pad - 1]
        end = -90 + 360 * fraction
        draw.arc(box, -90, end, fill=color, width=width)
        centre, radius = big / 2, (big - width) / 2
        for angle in (-90, end):               # round caps
            x = centre + radius * math.cos(math.radians(angle))
            y = centre + radius * math.sin(math.radians(angle))
            draw.ellipse([x - width / 2, y - width / 2, x + width / 2, y + width / 2], fill=color)
    return image.resize((size, size), Image.LANCZOS)


class CircularProgress(tkinter.Canvas):
    """`set_target(0.52)` sweeps the ring to 52% and shows "52%" with a caption underneath."""

    def __init__(self, master, size: int = 132, thickness: int = 10, face: str = t.GLASS, color: str = t.ACCENT,
                 track: str = t.GLASS_ACCENT, caption: str = "ready"):
        super().__init__(master, width=size, height=size, bg=face, highlightthickness=0, bd=0)
        self.size, self.thickness, self.face, self.color = size, thickness, face, color
        self._track = track
        self.value = 0.0                  # what is drawn right now
        self.target = 0.0
        self.caption = caption
        self.frames = 0                   # animation frames drawn (the tests watch this)
        self._job = None
        self._photo = None
        self._image_item = self.create_image(0, 0, anchor="nw")
        self._percent = self.create_text(size / 2, size / 2 - 8, text="0%", fill=t.TEXT,
                                         font=(t.FAMILY, -max(18, size // 5), "bold"))
        self._label = self.create_text(size / 2, size / 2 + size // 6, text=caption, fill=t.MUTED,
                                       font=(t.FAMILY, -max(10, size // 12)), width=size - 2 * thickness - 14,
                                       justify="center")
        self._draw()

    # -- public API (the old flat bar's get/set still work)
    def get(self) -> float:
        return self.value

    def set(self, fraction: float, caption: str | None = None, animate: bool = True) -> None:
        self.set_target(fraction, caption, animate)

    def set_target(self, fraction: float, caption: str | None = None, animate: bool = True) -> None:
        self.target = min(max(float(fraction), 0.0), 1.0)
        if caption is not None:
            self.caption = caption
            self.itemconfigure(self._label, text=caption)
        if not animate:
            self._stop()
            self.value = self.target
            self._draw()
        elif self._job is None:
            self._step()

    def reset(self, caption: str = "ready") -> None:
        self.set_target(0.0, caption, animate=False)

    @property
    def animating(self) -> bool:
        return self._job is not None

    # -- animation
    def _step(self) -> None:
        self._job = None
        if repaint.is_quiet(self):                       # minimized: pause; resume() continues on restore
            return
        gap = self.target - self.value
        if abs(gap) < SETTLED:
            self.value = self.target
            self._draw()
            return
        self.value += gap * EASE
        self._draw()
        self._job = self.after(FRAME_MS, self._step)

    def resume(self) -> None:
        """Called after a restore: pick up an animation that was paused while minimized."""
        if self._job is None and abs(self.target - self.value) >= SETTLED:
            self._step()

    def _stop(self) -> None:
        if self._job is not None:
            self.after_cancel(self._job)
            self._job = None

    def destroy(self) -> None:
        self._stop()
        super().destroy()

    def _draw(self) -> None:
        base = track_image(self.size, self.thickness, self._track, self.face)
        self._photo = ImageTk.PhotoImage(arc_image(self.size, self.thickness, self.value, base, self.color),
                                         master=self)
        self.itemconfigure(self._image_item, image=self._photo)
        self.tag_lower(self._image_item)
        self.itemconfigure(self._percent, text=f"{round(self.value * 100)}%")
        self.frames += 1
