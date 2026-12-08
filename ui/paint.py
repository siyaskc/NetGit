"""Draws crisp cards, pills and text straight onto a Tk canvas.

Tk's canvas does not anti-alias curves, so rounded corners are small
supersampled images (cached) and the straight edges are plain rectangles.
"""
from __future__ import annotations

from functools import lru_cache

from PIL import Image, ImageDraw, ImageTk

from . import theme as t


@lru_cache(maxsize=256)
def corner_tiles(radius: int, fill: str, borders: tuple, line: int, under: str, drop: int) -> tuple:
    """The supersampled corner images for one card style, computed once per size/colour and then reused."""
    k = 4
    size, r = radius * 2 * k, radius * k
    far = drop * 2
    quads = ((0, 0, radius, radius), (radius, 0, radius * 2, radius),
             (0, radius, radius, radius * 2 + far), (radius, radius, radius * 2, radius * 2 + far))
    tiles = []
    for quad, border in zip(quads, borders):
        image = Image.new("RGB", (size, size + far * k), under)
        draw = ImageDraw.Draw(image)
        if drop:
            for offset, color in ((far, t.SHADOW_FAR), (drop, t.SHADOW)):
                draw.ellipse([0, offset * k, size - 1, size - 1 + offset * k], fill=color)
                draw.rectangle([0, r, size - 1, r + offset * k], fill=color)
        draw.ellipse([0, 0, size - 1, size - 1], fill=border or fill)
        if border:
            draw.ellipse([line * k, line * k, size - 1 - line * k, size - 1 - line * k], fill=fill)
        image = image.resize((radius * 2, radius * 2 + far), Image.LANCZOS)
        tiles.append(image.crop(quad))
    return tuple(tiles)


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

    def _corner(self, radius: int, fill: str, borders: tuple, line: int, under: str, drop: int):
        """Four opaque corner tiles pre-blended onto the surface beneath them.

        `borders` holds the edge colour of each corner (top-left, top-right, bottom-left, bottom-right), so
        a glass card can catch light along its top and left and fall into shadow along its bottom and right.
        Opaque images matter: Tk on Windows alpha-blends translucent ones in software on every repaint,
        which makes scrolling expensive. The pixels are shared by every canvas (see `corner_tiles`); only the
        cheap PhotoImage wrappers belong to this one.
        """
        key = (radius, fill, borders, line, under, drop)
        if key not in self._corners:
            self._corners[key] = [ImageTk.PhotoImage(image, master=self.canvas)
                                  for image in corner_tiles(radius, fill, borders, line, under, drop)]
        return self._corners[key]

    @staticmethod
    def _edges(border) -> tuple:
        """(top, right, bottom, left) edge colours from one colour, or a (light, dark) pair."""
        if not border:
            return ("", "", "", "")
        light, dark = (border, border) if isinstance(border, str) else border
        return (light, dark, dark, light)

    def box(self, x, y, w, h, radius=10, fill=t.SURFACE, border="", under=t.SURFACE, drop=0, highlight=False):
        """Rounded rectangle. `under` is the colour behind it; `drop` adds a soft shadow.

        `border` is a colour, or a (light, dark) pair for glass edges; `highlight` adds the bright inner
        line along the top and left that makes a surface read as glass.
        """
        x1, y1 = self.px(self.ox + x), self.px(self.oy + y)
        x2, y2 = self.px(self.ox + x + w), self.px(self.oy + y + h)
        r = max(1, min(self.px(radius), (x2 - x1) // 2, (y2 - y1) // 2))
        line = max(1, int(self.scale)) if border else 0
        drop = self.px(drop) if drop else 0
        top, right, bottom, left = self._edges(border)

        def rect(a, b, c, d, color):
            if c > a and d > b:
                self.canvas.create_rectangle(a, b, c, d, fill=color, outline="", width=0, tags=self.tag)

        rect(x1 + r, y1, x2 - r, y2, fill)
        rect(x1, y1 + r, x2, y2 - r, fill)
        if border:
            rect(x1 + r, y1, x2 - r, y1 + line, top)
            rect(x1 + r, y2 - line, x2 - r, y2, bottom)
            rect(x1, y1 + r, x1 + line, y2 - r, left)
            rect(x2 - line, y1 + r, x2, y2 - r, right)
        if drop:
            rect(x1 + r, y2, x2 - r, y2 + drop, t.SHADOW)
            rect(x1 + r, y2 + drop, x2 - r, y2 + drop * 2, t.SHADOW_FAR)
        # corners: top-left catches light, bottom-right is darkest, the other two sit between
        corners = self._corner(r, fill, (top, top if top == right else right, left if left == bottom else bottom,
                                         bottom), line, under, drop)
        for image, cx, cy in zip(corners, (x1, x2 - r, x1, x2 - r), (y1, y1, y2 - r, y2 - r)):
            self.canvas.create_image(cx, cy, image=image, anchor="nw", tags=self.tag)
        if highlight and border:
            rect(x1 + r, y1 + line, x2 - r, y1 + line * 2, t.GLASS_HI)
            rect(x1 + line, y1 + r, x1 + line * 2, y2 - r, t.GLASS_HI)

    def card(self, x, y, w, h, fill=t.GLASS, border=None, radius=12, shadow=True, under=t.BG, hover=False):
        """A frosted glass card: light top/left edge, darker bottom/right edge, inner highlight, soft shadow."""
        if border is None:
            border = (t.ACCENT_BORDER, "#93C5FD") if hover else (t.GLASS_EDGE_LIGHT, t.GLASS_EDGE_DARK)
        if hover and fill == t.GLASS:
            fill = t.GLASS_HOVER
        self.box(x, y, w, h, radius, fill, border, under, drop=2 if shadow else 0, highlight=True)

    def pill(self, x, y, label, colors, width=None, height=20, under=t.SURFACE) -> float:
        width = width or self.text_width(label, 10, "bold") + 18
        self.box(x, y, width, height, height / 2, colors[0], under=under)
        self.text(x + width / 2, y + height / 2, label, 10, colors[1], "bold", anchor="center")
        return width
