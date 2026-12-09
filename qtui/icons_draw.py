"""Small line icons for the sidebar, drawn with Pillow so they align on every system."""
from __future__ import annotations

from PIL import Image, ImageDraw

SIZE = 18          # design grid
SCALE = 8


def draw_icon(name: str, color: str) -> Image.Image:
    image = Image.new("RGBA", (SIZE * SCALE, SIZE * SCALE), (0, 0, 0, 0))
    d = ImageDraw.Draw(image)
    width = round(1.6 * SCALE)

    def p(*values):
        return [v * SCALE for v in values]

    def line(*points):
        d.line(p(*points), fill=color, width=width, joint="curve")
        for x, y in (points[:2], points[-2:]):        # round caps
            d.ellipse(p(x - 0.8, y - 0.8, x + 0.8, y + 0.8), fill=color)

    def box(x0, y0, x1, y1, radius=1.5):
        d.rounded_rectangle(p(x0, y0, x1, y1), radius * SCALE, outline=color, width=width)

    def ring(x, y, r):
        d.ellipse(p(x - r, y - r, x + r, y + r), outline=color, width=width)

    def dot(x, y, r):
        d.ellipse(p(x - r, y - r, x + r, y + r), fill=color)

    if name == "dashboard":
        for x, y in ((2, 2), (10, 2), (2, 10), (10, 10)):
            box(x, y, x + 6, y + 6)
    elif name == "scan":
        ring(9, 9, 7)
        ring(9, 9, 3)
    elif name == "topology":
        line(9, 3.5, 4, 13.5)
        line(9, 3.5, 14, 13.5)
        line(4, 13.5, 14, 13.5)
        dot(9, 3.5, 2.0)
        dot(4, 13.5, 2.0)
        dot(14, 13.5, 2.0)
    elif name == "watch":
        line(2, 10, 5, 10, 7.5, 4, 10.5, 14, 13, 9, 16, 9)
    elif name == "compare":
        line(3, 6, 15, 6)
        line(12, 3, 15, 6, 12, 9)
        line(15, 12.5, 3, 12.5)
        line(6, 9.5, 3, 12.5, 6, 15.5)
    elif name == "assistant":      # a four-point sparkle
        line(9, 1.5, 11, 7, 16.5, 9, 11, 11, 9, 16.5, 7, 11, 1.5, 9, 7, 7, 9, 1.5)
    elif name == "nmap":
        ring(9, 9, 5.5)
        dot(9, 9, 1.4)
        for points in ((9, 1.5, 9, 3.5), (9, 14.5, 9, 16.5), (1.5, 9, 3.5, 9), (14.5, 9, 16.5, 9)):
            line(*points)
    elif name == "wireshark":
        for y in (5, 9, 13):
            line(2, y, 5, y - 2, 9, y + 1, 13, y - 2, 16, y)
    elif name == "connectors":
        line(6.5, 2, 6.5, 5.5)
        line(11.5, 2, 11.5, 5.5)
        box(4, 5.5, 14, 11.5, 2.5)
        line(9, 11.5, 9, 16)
    elif name == "export":
        line(9, 2, 9, 11)
        line(5.5, 7.5, 9, 11, 12.5, 7.5)
        line(3, 12.5, 3, 15.5, 15, 15.5, 15, 12.5)
    else:
        raise ValueError(f"unknown icon {name}")
    return image.resize((SIZE * 4, SIZE * 4), Image.LANCZOS)
