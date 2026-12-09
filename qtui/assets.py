"""Pillow-drawn artwork (logo, line icons) as Qt pixmaps, cached."""
from __future__ import annotations

from functools import lru_cache

from PIL import Image
from PySide6.QtGui import QIcon, QImage, QPixmap

from core.logo import draw_logo
from .icons_draw import draw_icon


def to_pixmap(image: Image.Image, size: int | None = None) -> QPixmap:
    image = image.convert("RGBA")
    if size:
        image = image.resize((size, size), Image.LANCZOS)
    data = image.tobytes("raw", "RGBA")
    qimage = QImage(data, image.width, image.height, image.width * 4, QImage.Format.Format_RGBA8888).copy()
    return QPixmap.fromImage(qimage)


@lru_cache(maxsize=64)
def icon(name: str, color: str, size: int = 18) -> QIcon:
    return QIcon(to_pixmap(draw_icon(name, color), size * 2))     # 2x source stays crisp on high-DPI screens


@lru_cache(maxsize=4)
def logo(size: int = 36) -> QPixmap:
    return to_pixmap(draw_logo(256), size * 2)
