"""Glass surfaces drawn by Qt itself.

Every surface is opaque or composited by Qt over an opaque parent, so a minimize/restore can never expose an
unpainted (black) area: the toolkit repaints the whole window from one backing store. No QGraphicsEffect is used
(effects render offscreen and are a classic source of flicker); the elevation shadow is a few stacked rounded
rectangles.
"""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPainterPath, QPen, QRadialGradient
from PySide6.QtWidgets import QFrame, QWidget

from . import theme as t


def draw_glass(p: QPainter, rect: QRectF, radius: float, fill_top="#FFFFFF", fill_bottom="#F8FAFD",
               elevation: int = t.SHADOW, effects: bool | None = None) -> None:
    """Soft shadow, frosted white body, 1px dark lower/right edge and a bright top/left specular highlight."""
    effects = t.effects_enabled() if effects is None else effects
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    body = rect.adjusted(elevation, elevation - 3, -elevation, -elevation - 1)
    if effects:
        for i in range(elevation, 0, -1):                          # outermost ring first, fainter
            ring = body.adjusted(-i, -i + 4, i, i + 4)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(71, 99, 160, int(2.2 + (elevation - i) * 0.55)))
            p.drawRoundedRect(ring, radius + i, radius + i)
    gradient = QLinearGradient(body.topLeft(), body.bottomLeft())
    gradient.setColorAt(0, QColor(fill_top))
    gradient.setColorAt(1, QColor(fill_bottom))
    p.setBrush(gradient)
    p.setPen(QPen(QColor(t.EDGE_DARK), 1))
    p.drawRoundedRect(body, radius, radius)
    if effects:
        # specular rim: light catches the top and left edges
        rim = body.adjusted(1, 1, -1, -1)
        path = QPainterPath()
        path.addRoundedRect(rim, radius - 1, radius - 1)
        pen = QPen(QColor(255, 255, 255, 235), 1.4)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setClipRect(QRectF(rim.left() - 2, rim.top() - 2, rim.width() * 0.62, rim.height() * 0.5))
        p.drawPath(path)
        p.setClipping(False)


class GlassCard(QFrame):
    """A frosted card. Children are laid out inside `inset()`; the shadow lives in the margin."""

    def __init__(self, parent: QWidget | None = None, radius: float = t.RADIUS, pad: int = 14,
                 fill_top="#FFFFFF", fill_bottom="#F8FAFD", elevation: int = t.SHADOW):
        super().__init__(parent)
        self.radius, self.fill_top, self.fill_bottom, self.elevation = radius, fill_top, fill_bottom, elevation
        m = elevation + pad
        self.setContentsMargins(m, m - 2, m, m)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        draw_glass(p, QRectF(self.rect()), self.radius, self.fill_top, self.fill_bottom, self.elevation)
        p.end()


class Backdrop(QWidget):
    """Opaque page background with a faint periwinkle / sky glow. Always fully painted."""

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.fillRect(self.rect(), QColor(t.BG))
        if t.effects_enabled():
            w, h = self.width(), self.height()
            for cx, cy, r, color in ((w * 0.92, h * 0.04, max(w, h) * 0.55, QColor(199, 210, 254, 90)),
                                     (w * 0.06, h * 0.98, max(w, h) * 0.5, QColor(186, 230, 253, 80))):
                glow = QRadialGradient(QPointF(cx, cy), r)
                glow.setColorAt(0, color)
                glow.setColorAt(1, QColor(color.red(), color.green(), color.blue(), 0))
                p.fillRect(self.rect(), glow)
        p.end()
