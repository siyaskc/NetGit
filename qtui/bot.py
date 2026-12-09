"""NetGit's assistant mascot: a small 3D-style bot looking upward, drawn with Qt (original artwork).

Soft gradients give it depth; the background is fully transparent (no square edges). The idle motion is a gentle
float, a tiny head tilt and an occasional blink. With NETGIT_NO_EFFECTS=1 (or when the widget is hidden) it is a
still image.
"""
from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer
from PySide6.QtGui import QBrush, QColor, QLinearGradient, QPainter, QPainterPath, QPen, QRadialGradient
from PySide6.QtWidgets import QWidget

from . import theme as t

FRAME_MS = 33                    # ~30 fps is plenty for a slow float


def _grad(top: str, bottom: str, rect: QRectF, angle_vertical: bool = True) -> QLinearGradient:
    g = QLinearGradient(rect.topLeft(), rect.bottomLeft() if angle_vertical else rect.topRight())
    g.setColorAt(0, QColor(top))
    g.setColorAt(1, QColor(bottom))
    return g


class BotWidget(QWidget):
    def __init__(self, size: int = 150, parent=None):
        super().__init__(parent)
        self.setFixedSize(size, int(size * 1.12))
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.phase = 0.0
        self.blink = 0.0                       # 0 open .. 1 closed
        self._ticks = 0
        self.frames = 0
        self._timer = QTimer(self)
        self._timer.setInterval(FRAME_MS)
        self._timer.timeout.connect(self._step)

    # -- animation
    def showEvent(self, event):
        super().showEvent(event)
        if t.effects_enabled():
            self._timer.start()

    def hideEvent(self, event):
        super().hideEvent(event)
        self._timer.stop()

    @property
    def animating(self) -> bool:
        return self._timer.isActive()

    def _step(self) -> None:
        self.frames += 1
        self._ticks += 1
        self.phase = (self.phase + 0.045) % (2 * math.pi)
        cycle = self._ticks % 150                      # blink about every 5 s, ~0.3 s long
        self.blink = max(0.0, 1 - abs(cycle - 4) / 4) if cycle < 8 else 0.0
        self.update()

    # -- painting
    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width()
        u = w / 150.0                                  # design grid: 150 wide
        bob = math.sin(self.phase) * 2.5 * u if self.animating else 0.0
        tilt = math.sin(self.phase * 0.5) * 1.6 if self.animating else 0.0
        p.scale(u, u)
        # ground shadow
        shadow = QRadialGradient(QPointF(75, 160), 46)
        shadow.setColorAt(0, QColor(30, 58, 110, 70))
        shadow.setColorAt(1, QColor(30, 58, 110, 0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(shadow)
        p.drawEllipse(QPointF(75, 160), 46 - bob * 0.3, 7)
        p.translate(0, bob)
        self._body(p)
        p.save()
        p.translate(76, 78)
        p.rotate(-9 + tilt)                            # head tipped back: looking up
        p.translate(-76, -78)
        self._head(p)
        p.restore()
        p.end()

    def _body(self, p: QPainter) -> None:
        # legs
        for x in (56, 80):
            r = QRectF(x, 128, 17, 26)
            p.setBrush(_grad("#2E4B78", "#17294A", r))
            p.setPen(Qt.PenStyle.NoPen)
            p.drawRoundedRect(r, 8, 8)
        # arms
        for x, a in ((34, 14), (110, -14)):
            p.save()
            p.translate(x + 7, 100)
            p.rotate(a)
            r = QRectF(-7, -4, 14, 36)
            p.setBrush(_grad("#35558A", "#1A2E52", r))
            p.drawRoundedRect(r, 7, 7)
            p.restore()
        # torso
        r = QRectF(46, 88, 60, 50)
        p.setBrush(_grad("#3A5C94", "#1A2D50", r))
        p.drawRoundedRect(r, 22, 22)
        shine = QPainterPath()
        shine.addRoundedRect(QRectF(52, 92, 20, 36), 10, 10)
        p.setBrush(QColor(255, 255, 255, 34))
        p.drawPath(shine)
        # chest light
        glow = QRadialGradient(QPointF(80, 116), 9)
        glow.setColorAt(0, QColor("#8FD0FF"))
        glow.setColorAt(1, QColor(37, 99, 235, 0))
        p.setBrush(glow)
        p.drawEllipse(QPointF(80, 116), 9, 9)
        p.setBrush(QColor("#CFE9FF"))
        p.drawEllipse(QPointF(80, 116), 2.6, 2.6)

    def _head(self, p: QPainter) -> None:
        # antenna with a glowing orb
        p.setPen(QPen(QColor("#22385F"), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(100, 36), QPointF(108, 20))
        orb = QRadialGradient(QPointF(107, 17), 8)
        orb.setColorAt(0, QColor("#FFFFFF"))
        orb.setColorAt(0.35, QColor("#7DC2FF"))
        orb.setColorAt(1, QColor("#2563EB"))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(orb)
        p.drawEllipse(QPointF(108, 18), 6.5, 6.5)
        # shell
        shell = QRectF(24, 30, 104, 70)
        p.setBrush(_grad("#46689F", "#1B2F55", shell))
        p.drawRoundedRect(shell, 30, 30)
        rim = QPainterPath()
        rim.addRoundedRect(shell.adjusted(1.5, 1.5, -1.5, -1.5), 28, 28)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor(255, 255, 255, 60), 1.6))
        p.drawPath(rim)
        # visor
        visor = QRectF(32, 38, 88, 52)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(_grad("#0B1220", "#02050B", visor))
        p.drawRoundedRect(visor, 24, 24)
        sheen = QPainterPath()
        sheen.addRoundedRect(QRectF(38, 42, 52, 12), 6, 6)
        p.setBrush(QColor(255, 255, 255, 22))
        p.drawPath(sheen)
        # eyes: glowing half-discs sitting high in the visor = looking up
        open_ = 1 - 0.85 * self.blink
        for cx in (55, 97):
            eye = QPainterPath()
            top, base = 52.0, 66.0
            height = (base - top) * open_
            eye.moveTo(cx - 11, base)
            eye.arcTo(QRectF(cx - 11, base - height, 22, height * 2), 180, -180)
            eye.closeSubpath()
            p.setBrush(QColor("#F4FAFF"))
            p.drawPath(eye)
        p.setBrush(QColor("#F4FAFF"))
        p.drawRoundedRect(QRectF(44, 65, 62, 2.6), 1.3, 1.3)      # brow line under the eyes
        # side ear pod
        pod = QRectF(118, 54, 12, 22)
        p.setBrush(_grad("#3B5E96", "#1A2E52", pod))
        p.drawRoundedRect(pod, 6, 6)
