"""Draws crisp cards, pills and text straight onto a Tk canvas.

Tk's canvas does not anti-alias curves, so rounded corners are small
supersampled images (cached) and the straight edges are plain rectangles.
"""
from __future__ import annotations

from PIL import Image, ImageDraw, ImageTk

from . import theme as t


class Painter:
    def __init__(self, canvas):
        self.canvas = canvas
        self.scale = 1.0
        self._corners: dict = {}
        self._fonts: dict = {}
        # set per block before drawing
        self.ox = 0.0
        self.oy = 0.0
        self.tag = ""

    def reset(self, scale: float) -> None:
        if scale != self.scale:
            self.scale = scale
            self._corners.clear()
            self._fonts.clear()

    def px(self, value: float) -> int:
        return round(value * self.scale)

    def font(self, size: int, weight: str = "regular", mono: bool = False):
        key = (size, weight, mono)
        if key not in self._fonts:
            family, style = t.face(weight, mono)
            self._fonts[key] = (family, -self.px(size), style)
        return self._fonts[key]

    def text(self, x, y, value, size=13, color=t.TEXT, weight="regular", width=0, mono=False,
             anchor="nw") -> float:
        """Draw text and return its height in logical units."""
        item = self.canvas.create_text(
            self.px(self.ox + x), self.px(self.oy + y), text=value, anchor=anchor, fill=color,
            font=self.font(size, weight, mono), width=max(0, self.px(width)), tags=self.tag)
        box = self.canvas.bbox(item)
        return (box[3] - box[1]) / self.scale if box else size * 1.4

    def text_width(self, value, size=13, weight="regular") -> float:
        item = self.canvas.create_text(0, -10000, text=value, anchor="nw", font=self.font(size, weight))
        box = self.canvas.bbox(item)
        self.canvas.delete(item)
        return (box[2] - box[0]) / self.scale if box else 0

    def _corner(self, radius: int, fill: str, border: str, line: int):
        key = (radius, fill, border, line)
        if key not in self._corners:
            k = 4
            size = radius * 2 * k
            image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
            ImageDraw.Draw(image).ellipse([0, 0, size - 1, size - 1], fill=border or fill)
            if border:
                ImageDraw.Draw(image).ellipse([line * k, line * k, size - 1 - line * k, size - 1 - line * k],
                                              fill=fill)
            image = image.resize((radius * 2, radius * 2), Image.LANCZOS)
            self._corners[key] = [
                ImageTk.PhotoImage(image.crop(box), master=self.canvas) for box in (
                    (0, 0, radius, radius), (radius, 0, radius * 2, radius),
                    (0, radius, radius, radius * 2), (radius, radius, radius * 2, radius * 2))]
        return self._corners[key]

    def box(self, x, y, w, h, radius=10, fill=t.SURFACE, border=""):
        x1, y1 = self.px(self.ox + x), self.px(self.oy + y)
        x2, y2 = self.px(self.ox + x + w), self.px(self.oy + y + h)
        r = max(1, min(self.px(radius), (x2 - x1) // 2, (y2 - y1) // 2))
        line = max(1, int(self.scale)) if border else 0

        def rect(a, b, c, d, color):
            if c > a and d > b:
                self.canvas.create_rectangle(a, b, c, d, fill=color, outline="", width=0, tags=self.tag)

        rect(x1 + r, y1, x2 - r, y2, fill)
        rect(x1, y1 + r, x2, y2 - r, fill)
        if border:
            rect(x1 + r, y1, x2 - r, y1 + line, border)
            rect(x1 + r, y2 - line, x2 - r, y2, border)
            rect(x1, y1 + r, x1 + line, y2 - r, border)
            rect(x2 - line, y1 + r, x2, y2 - r, border)
        corners = self._corner(r, fill, border, line)
        for image, cx, cy in zip(corners, (x1, x2 - r, x1, x2 - r), (y1, y1, y2 - r, y2 - r)):
            self.canvas.create_image(cx, cy, image=image, anchor="nw", tags=self.tag)

    def card(self, x, y, w, h, fill=t.SURFACE, border=t.BORDER, radius=10, shadow=True):
        if shadow:
            self.box(x, y + 2, w, h, radius, t.SHADOW)
        self.box(x, y, w, h, radius, fill, border)

    def pill(self, x, y, label, colors, width=None, height=20) -> float:
        width = width or self.text_width(label, 10, "bold") + 18
        self.box(x, y, width, height, height / 2, colors[0])
        self.text(x + width / 2, y + height / 2, label, 10, colors[1], "bold", anchor="center")
        return width
