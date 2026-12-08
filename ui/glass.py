"""Liquid-glass imagery: soft light behind pages, an accent line, and safe window hints.

Everything is rendered once with Pillow and cached. Images are fully opaque (blended onto the page
colour beforehand), because Tk alpha-blends translucent images in software on every repaint.
"""
from __future__ import annotations

import os
import sys
from functools import lru_cache

from PIL import Image, ImageChops, ImageDraw, ImageFilter

from . import theme as t

GLOW_HEIGHT = 380          # logical pixels of soft colour at the top of a page
MAX_WIDTH = 3000


def effects_enabled() -> bool:
    """NETGIT_NO_EFFECTS=1 turns off decorative imagery (slow remote desktops, screenshots, CI)."""
    return os.environ.get("NETGIT_NO_EFFECTS", "") not in ("1", "true", "yes")


def _rgb(color: str) -> tuple[int, int, int]:
    return tuple(int(color[i:i + 2], 16) for i in (1, 3, 5))


def blend(base: str, over: str, amount: float) -> str:
    a, b = _rgb(base), _rgb(over)
    return "#%02X%02X%02X" % tuple(round(x + (y - x) * amount) for x, y in zip(a, b))


@lru_cache(maxsize=16)
def glow(width: int, height: int) -> Image.Image:
    """Pale indigo/blue/violet light pooling at the top corners and fading into the page colour."""
    width, height = max(2, min(width, MAX_WIDTH)), max(2, height)
    k = 4                                       # work small, then scale up: the blur hides it
    w, h = max(2, width // k), max(2, height // k)
    base = Image.new("RGB", (w, h), t.BG)
    for (cx, cy, radius, color, strength) in (
            (0.92, -0.05, 0.55, t.AURORA[0], 1.0), (0.12, -0.10, 0.45, t.AURORA[1], 0.9),
            (0.62, 0.05, 0.38, t.AURORA[2], 0.6)):
        mask = Image.new("L", (w, h), 0)
        r = int(max(w, h) * radius)
        ImageDraw.Draw(mask).ellipse([int(cx * w) - r, int(cy * h) - r // 2, int(cx * w) + r, int(cy * h) + r // 2],
                                     fill=int(255 * strength))
        mask = mask.filter(ImageFilter.GaussianBlur(max(2, r // 3)))
        base.paste(Image.new("RGB", (w, h), color), (0, 0), mask)
    # strongest a little below the top and fading to nothing at every edge, so no hard seam shows where the
    # image meets the flat page colour above, beside and beneath it
    fade = Image.new("L", (w, h))
    pixels = fade.load()
    ramp = 18                                   # small-image pixels (x4 on screen)
    for y in range(h):
        vertical = min(1.0, y / ramp) * (1 - y / h)
        for x in range(w):
            horizontal = min(1.0, x / ramp, (w - 1 - x) / ramp)
            pixels[x, y] = round(255 * vertical * horizontal)
    page = Image.new("RGB", (w, h), t.BG)
    out = Image.composite(base, page, fade)
    out = Image.blend(page, out, 0.6)             # keep it faint: cards are pre-blended on the flat page colour
    out = out.resize((width, height), Image.BICUBIC)
    # a whisper of grain breaks the 8-bit banding that smooth, very pale gradients otherwise show
    grain = Image.effect_noise((width, height), 1.2).convert("RGB")
    return ImageChops.add(out, grain, 1.0, -128)


@lru_cache(maxsize=8)
def accent_line(width: int, height: int = 3) -> Image.Image:
    """Royal blue sliding into indigo and sky: the thin light edge along the top of the window."""
    stops = [_rgb(c) for c in (t.ACCENT, "#6366F1", "#60A5FA")]
    width = max(2, min(width, MAX_WIDTH))
    image = Image.new("RGB", (width, height))
    pixels = image.load()
    for x in range(width):
        pos = x / (width - 1) * (len(stops) - 1)
        i = min(int(pos), len(stops) - 2)
        f = pos - i
        color = tuple(round(a + (b - a) * f) for a, b in zip(stops[i], stops[i + 1]))
        for y in range(height):
            pixels[x, y] = color
    return image


# ---- platform window hints --------------------------------------------------------------------
DWMWA_WINDOW_CORNER_PREFERENCE = 33
DWMWA_BORDER_COLOR = 34
DWMWA_CAPTION_COLOR = 35
DWMWA_TEXT_COLOR = 36


def windows_build() -> int:
    try:
        return sys.getwindowsversion().build          # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return 0


def _colorref(color: str) -> int:
    r, g, b = _rgb(color)
    return r | (g << 8) | (b << 16)


def apply_window_hints(window, platform: str | None = None, build: int | None = None, dwm=None) -> str:
    """Tint the title bar and border to match the glass UI on Windows 11. Never raises, never blocks.

    Returns "dwm" when applied and otherwise the reason it was skipped. Linux window managers draw their
    own decorations (X11 and Wayland offer no portable backdrop hint), so there it is a deliberate no-op.
    """
    platform = platform or sys.platform
    if not effects_enabled():
        return "disabled"
    if platform != "win32":
        return "not-windows"
    try:
        if (build if build is not None else windows_build()) < 22000:
            return "old-windows"                       # these attributes arrived with Windows 11
        if dwm is None:
            import ctypes
            dwm = ctypes.windll.dwmapi
        import ctypes
        window.update_idletasks()
        handle = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()

        def attribute(code: int, value: int) -> None:
            number = ctypes.c_int(value)
            dwm.DwmSetWindowAttribute(handle, code, ctypes.byref(number), ctypes.sizeof(number))

        attribute(DWMWA_WINDOW_CORNER_PREFERENCE, 2)             # rounded corners
        attribute(DWMWA_CAPTION_COLOR, _colorref(t.GLASS_PANEL))
        attribute(DWMWA_TEXT_COLOR, _colorref(t.TEXT))
        attribute(DWMWA_BORDER_COLOR, _colorref(t.ACCENT))
        return "dwm"
    except Exception:       # a cosmetic hint must never stop the app from starting
        return "failed"


@lru_cache(maxsize=8)
def topology(width: int, height: int):
    """A faint network-node diagram for the hero card: a dot grid, links and three connected nodes.

    Opaque and pre-blended on the hero tint so it costs nothing to paint. Cached by size.
    """
    from PIL import Image, ImageDraw
    k = 3
    w, h = max(40, int(width)) * k, max(40, int(height)) * k
    face = tuple(int(t.MIST[i:i + 2], 16) for i in (1, 3, 5))
    image = Image.new("RGB", (w, h), face)
    draw = ImageDraw.Draw(image)
    dot, line = blend(t.MIST, t.ACCENT, 0.16), blend(t.MIST, t.ACCENT, 0.30)
    step = 22 * k
    for x in range(step, w, step):
        for y in range(step, h, step):
            draw.ellipse([x - k, y - k, x + k, y + k], fill=dot)
    nodes = [(0.18, 0.62, 13), (0.52, 0.30, 17), (0.84, 0.66, 13), (0.50, 0.88, 8), (0.90, 0.22, 7)]
    points = [(int(w * x), int(h * y), r * k) for x, y, r in nodes]
    for a, b in ((0, 1), (1, 2), (1, 3), (1, 4), (0, 3), (3, 2)):
        draw.line([points[a][:2], points[b][:2]], fill=line, width=2 * k)
    for index, (x, y, r) in enumerate(points):
        ring = blend(t.MIST, t.ACCENT, 0.22)
        draw.ellipse([x - r * 1.9, y - r * 1.9, x + r * 1.9, y + r * 1.9], fill=ring)
        draw.ellipse([x - r, y - r, x + r, y + r], fill=t.ACCENT if index == 1 else blend(t.MIST, t.ACCENT, 0.75))
    return image.resize((w // k, h // k), Image.LANCZOS)
