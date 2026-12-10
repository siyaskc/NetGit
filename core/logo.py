"""The NetGit mark: three connected network nodes on an electric violet badge.

Drawn with Pillow only, so the icon, sidebar and exported reports share one design.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

ICON_SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]
BRAND = (147, 51, 234)          # #9333EA Electric Violet
BRAND_LIGHT = (168, 85, 247)    # #A855F7 Violet Glow
BRAND_DEEP = (109, 40, 217)     # #6D28D9 Deep Violet
BEAM_SOFT = (216, 180, 254)     # #D8B4FE Soft Violet Beam
NODES = ((0.500, 0.265), (0.255, 0.700), (0.745, 0.700))   # apex, left, right


def draw_logo(size: int = 256) -> Image.Image:
    """Render supersampled. Small sizes get heavier strokes and no glow."""
    scale = 4 if size >= 64 else 8
    s = size * scale
    small = size <= 32
    node_r = s * (0.130 if small else 0.098)
    line_w = max(1, round(s * (0.080 if small else 0.042)))

    gradient = Image.new("RGB", (1, s))
    for y in range(s):
        t = y / (s - 1)
        a, b, k = (BRAND_LIGHT, BRAND, t * 2) if t < 0.5 else (BRAND, BRAND_DEEP, t * 2 - 1)
        gradient.putpixel((0, y), tuple(round(p + (q - p) * k) for p, q in zip(a, b)))
    mask = Image.new("L", (s, s), 0)
    inset = 0 if small else round(s * 0.02)
    ImageDraw.Draw(mask).rounded_rectangle([inset, inset, s - 1 - inset, s - 1 - inset],
                                           radius=round(s * 0.23), fill=255)
    badge = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    badge.paste(gradient.resize((s, s)), (0, 0), mask)

    points = [(x * s, y * s) for x, y in NODES]

    def circle(draw, center, radius, fill):
        x, y = center
        draw.ellipse([x - radius, y - radius, x + radius, y + radius], fill=fill)

    if not small:
        glow = Image.new("RGBA", (s, s), (192, 132, 252, 0))
        glow_draw = ImageDraw.Draw(glow)
        for point in points:
            circle(glow_draw, point, node_r * 1.55, (216, 180, 254, 185))
        glow = glow.filter(ImageFilter.GaussianBlur(s * 0.035))
        badge = Image.alpha_composite(badge, glow)

    draw = ImageDraw.Draw(badge)
    for start, end in ((0, 1), (0, 2), (1, 2)):
        draw.line([points[start], points[end]], fill=BEAM_SOFT + (255,), width=line_w)
    for point in points:
        circle(draw, point, node_r, (255, 255, 255, 255))
        if not small:
            circle(draw, point, node_r * 0.42, BRAND + (255,))
    return badge.resize((size, size), Image.LANCZOS)


def save_ico(path: Path) -> Path:
    """Each icon size is drawn natively instead of downscaling one bitmap."""
    path.parent.mkdir(parents=True, exist_ok=True)
    images = [draw_logo(n) for n in sorted(ICON_SIZES, reverse=True)]
    images[0].save(path, format="ICO", sizes=[(n, n) for n in ICON_SIZES], append_images=images[1:])
    return path
