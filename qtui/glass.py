"""White and Blue neumorphic surfaces drawn natively by Qt.

Every surface is opaque or composited by Qt over an opaque parent, so minimize/restore/maximize can never expose
an unpainted (black) area: the toolkit repaints the whole window from one backing store. No QGraphicsEffect is used
(effects render offscreen and cause flicker); soft top-left light blooms and bottom-right cool-blue shadows are
drawn directly with stacked rounded rectangles.
"""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPainterPath, QPen, QRadialGradient
from PySide6.QtWidgets import QFrame, QWidget

from . import theme as t


def draw_neu(p: QPainter, rect: QRectF, radius: float, fill_top: str = "#FFFFFF", fill_bottom: str = "#F5F8FE",
             elevation: int = t.SHADOW, effects: bool | None = None) -> None:
    """Raised white/blue neumorphic surface: soft top-left light highlight + soft cool bottom-right shadow."""
    effects = t.effects_enabled() if effects is None else effects
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    body = rect.adjusted(elevation, elevation - 2, -elevation, -elevation)
    if effects and elevation > 0:
        # Top-left bright light halo + bottom-right cool slate-blue shadow (never muddy or dark)
        for i in range(elevation, 0, -1):
            frac = (elevation - i + 1) / max(elevation, 1)
            light_shift = i * 0.42
            light_ring = body.adjusted(-i * 0.72 - light_shift, -i * 0.72 - light_shift,
                                       i * 0.30 - light_shift, i * 0.30 - light_shift)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(255, 255, 255, int(18 + frac * 38)))
            p.drawRoundedRect(light_ring, radius + i * 0.65, radius + i * 0.65)

            dark_shift = i * 0.48
            dark_ring = body.adjusted(-i * 0.25 + dark_shift, -i * 0.25 + dark_shift,
                                      i * 0.72 + dark_shift, i * 0.72 + dark_shift)
            p.setBrush(QColor(152, 177, 214, int(3.0 + frac * 5.2)))
            p.drawRoundedRect(dark_ring, radius + i * 0.70, radius + i * 0.70)

    gradient = QLinearGradient(body.topLeft(), body.bottomRight())
    gradient.setColorAt(0, QColor(fill_top))
    gradient.setColorAt(1, QColor(fill_bottom))
    p.setBrush(gradient)
    p.setPen(QPen(QColor(t.EDGE_DARK if effects else t.BORDER_STRONG), 1.0))
    p.drawRoundedRect(body, radius, radius)

    if effects:
        rim = body.adjusted(1.0, 1.0, -1.0, -1.0)
        path = QPainterPath()
        path.addRoundedRect(rim, max(2.0, radius - 1.0), max(2.0, radius - 1.0))
        p.setPen(QPen(QColor(255, 255, 255, 240), 1.35))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setClipRect(QRectF(rim.left() - 2, rim.top() - 2, rim.width() * 0.72, rim.height() * 0.62))
        p.drawPath(path)
        p.setClipping(False)


# Keep draw_glass alias so external callers remain compatible.
draw_glass = draw_neu


def draw_inset(p: QPainter, rect: QRectF, radius: float = 12.0, fill_top: str = "#EBF1F9",
               fill_bottom: str = "#F3F7FD", effects: bool | None = None) -> None:
    """Recessed (inset) neumorphic well: soft inner top-left shadow and crisp inner bottom-right highlight."""
    effects = t.effects_enabled() if effects is None else effects
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    body = rect.adjusted(1.0, 1.0, -1.0, -1.0)
    grad = QLinearGradient(body.topLeft(), body.bottomRight())
    grad.setColorAt(0, QColor(fill_top))
    grad.setColorAt(1, QColor(fill_bottom))
    p.setBrush(grad)
    p.setPen(QPen(QColor(t.BORDER_STRONG), 1.0))
    p.drawRoundedRect(body, radius, radius)
    if effects:
        inner = body.adjusted(1.1, 1.1, -1.1, -1.1)
        path = QPainterPath()
        path.addRoundedRect(inner, max(2.0, radius - 1.0), max(2.0, radius - 1.0))
        p.setBrush(Qt.BrushStyle.NoBrush)
        # top-left inner shadow
        p.setPen(QPen(QColor(175, 195, 224, 120), 1.25))
        p.setClipRect(QRectF(inner.left() - 1, inner.top() - 1, inner.width() * 0.78, inner.height() * 0.68))
        p.drawPath(path)
        # bottom-right inner light bounce
        p.setPen(QPen(QColor(255, 255, 255, 235), 1.3))
        p.setClipRect(QRectF(inner.left() + inner.width() * 0.22, inner.top() + inner.height() * 0.32,
                             inner.width() * 0.80, inner.height() * 0.70))
        p.drawPath(path)
        p.setClipping(False)


class GlassCard(QFrame):
    """Raised neumorphic card. Children are laid out inside margins; elevation depth lives in the margin."""

    def __init__(self, parent: QWidget | None = None, radius: float = t.RADIUS, pad: int = 14,
                 fill_top: str = "#FFFFFF", fill_bottom: str = "#F5F8FE", elevation: int = t.SHADOW):
        super().__init__(parent)
        self.radius, self.fill_top, self.fill_bottom, self.elevation = radius, fill_top, fill_bottom, elevation
        m = elevation + pad
        self.setContentsMargins(m, m - 2, m, m)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        draw_neu(p, QRectF(self.rect()), self.radius, self.fill_top, self.fill_bottom, self.elevation)
        p.end()


NeuCard = GlassCard


class NeuWell(QFrame):
    """Recessed (inset) neumorphic container for grouped sections, metric pods, and command blocks."""

    def __init__(self, parent: QWidget | None = None, radius: float = 12.0, pad: int = 10,
                 fill_top: str = "#EBF1F9", fill_bottom: str = "#F4F8FD"):
        super().__init__(parent)
        self.radius, self.fill_top, self.fill_bottom = radius, fill_top, fill_bottom
        self.setContentsMargins(pad, pad, pad, pad)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        draw_inset(p, QRectF(self.rect()), self.radius, self.fill_top, self.fill_bottom)
        p.end()


class Backdrop(QWidget):
    """Opaque cool ice-white page background with subtle Royal Blue / crisp white ambient washes."""

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.fillRect(self.rect(), QColor(t.BG))
        if t.effects_enabled():
            w, h = self.width(), self.height()
            for cx, cy, r, color in ((w * 0.08, h * 0.05, max(w, h) * 0.55, QColor(255, 255, 255, 130)),
                                     (w * 0.92, h * 0.06, max(w, h) * 0.55, QColor(219, 234, 254, 105)),
                                     (w * 0.10, h * 0.96, max(w, h) * 0.52, QColor(224, 238, 255, 85))):
                glow = QRadialGradient(QPointF(cx, cy), r)
                glow.setColorAt(0, color)
                glow.setColorAt(1, QColor(color.red(), color.green(), color.blue(), 0))
                p.fillRect(self.rect(), glow)
        p.end()
