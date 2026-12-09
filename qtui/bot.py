"""NetGit's interactive 3D-style assistant mascot: upward-looking bot with smooth cursor gaze, blinking, and idle motion.

Drawn natively with Qt so the background stays fully transparent (no square edges). Tracks cursor movement smoothly
when the pointer moves near or over it, blinks naturally, and stays completely still when NETGIT_NO_EFFECTS=1 (or
NETGIT_REDUCED_MOTION=1) is set.
"""
from __future__ import annotations

import math

from PySide6.QtCore import QPoint, QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QCursor, QLinearGradient, QPainter, QPainterPath, QPen, QRadialGradient
from PySide6.QtWidgets import QWidget

from . import theme as t

FRAME_MS = 33                    # ~30 fps smooth idle float & gaze interpolation
DEFAULT_GAZE = (0.0, -0.35)      # signature upward-looking posture when idle
PROXIMITY_PX = 460.0             # cursor range around widget center that attracts gaze


def _grad(top: str, bottom: str, rect: QRectF, angle_vertical: bool = True) -> QLinearGradient:
    g = QLinearGradient(rect.topLeft(), rect.bottomLeft() if angle_vertical else rect.topRight())
    g.setColorAt(0, QColor(top))
    g.setColorAt(1, QColor(bottom))
    return g


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


class BotWidget(QWidget):
    clicked = Signal()

    def __init__(self, size: int = 150, parent=None):
        super().__init__(parent)
        self.setFixedSize(size, int(size * 1.12))
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setMouseTracking(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        self.phase = 0.0
        self.blink = 0.0                       # 0 open .. 1 closed
        self._ticks = 0
        self.frames = 0
        self._gaze_x, self._gaze_y = DEFAULT_GAZE
        self._target_gaze_x, self._target_gaze_y = DEFAULT_GAZE
        self._manual_pointer: QPointF | None = None
        self._last_cursor: QPoint | None = None
        self._hovered = False
        self._bounce = 0.0
        self._manual_blink_ticks = 0

        self._timer = QTimer(self)
        self._timer.setInterval(FRAME_MS)
        self._timer.timeout.connect(self._step)

    # -- public properties & interaction API
    @property
    def animating(self) -> bool:
        return self._timer.isActive()

    @property
    def gaze(self) -> tuple[float, float]:
        return (self._gaze_x, self._gaze_y)

    @property
    def target_gaze(self) -> tuple[float, float]:
        return (self._target_gaze_x, self._target_gaze_y)

    def look_at_local(self, pos: QPointF) -> None:
        """Aim gaze toward a widget-local coordinate when motion is enabled."""
        if t.reduced_motion():
            return
        self._manual_pointer = QPointF(pos)
        eye_center = QPointF(self.width() * 0.50, self.height() * 0.42)
        dx = (pos.x() - eye_center.x()) / max(self.width() * 0.65, 1.0)
        dy = (pos.y() - eye_center.y()) / max(self.height() * 0.65, 1.0)
        self._target_gaze_x = _clamp(dx, -1.0, 1.0)
        self._target_gaze_y = _clamp(dy, -1.0, 1.0)

    def look_at_global(self, global_pos: QPoint | QPointF) -> None:
        """Aim gaze toward a global screen coordinate if within proximity of the bot or its window."""
        if t.reduced_motion():
            return
        local = self.mapFromGlobal(QPointF(global_pos))
        self._update_target_from_local(local)

    def reset_gaze(self) -> None:
        self._manual_pointer = None
        self._target_gaze_x, self._target_gaze_y = DEFAULT_GAZE

    def trigger_blink(self) -> None:
        if not t.reduced_motion():
            self._manual_blink_ticks = 8
            self.update()

    def _update_target_from_local(self, local: QPointF) -> None:
        eye_center = QPointF(self.width() * 0.50, self.height() * 0.42)
        dist = math.hypot(local.x() - eye_center.x(), local.y() - eye_center.y())
        inside_window = False
        win = self.window()
        if win is not None and win.isVisible():
            win_pos = win.mapFromGlobal(self.mapToGlobal(local))
            inside_window = win.rect().contains(win_pos.toPoint())
        if dist <= PROXIMITY_PX or inside_window or self._hovered:
            self.look_at_local(local)
        else:
            self._target_gaze_x, self._target_gaze_y = DEFAULT_GAZE

    # -- Qt events
    def showEvent(self, event):
        super().showEvent(event)
        if not t.reduced_motion():
            self._timer.start()

    def hideEvent(self, event):
        super().hideEvent(event)
        self._timer.stop()

    def enterEvent(self, event):
        self._hovered = True
        if not t.reduced_motion():
            self.look_at_local(event.position())
        super().enterEvent(event)

    def leaveEvent(self, event):
        self._hovered = False
        if self._manual_pointer is None:
            self._target_gaze_x, self._target_gaze_y = DEFAULT_GAZE
        super().leaveEvent(event)

    def mouseMoveEvent(self, event):
        self._hovered = True
        self._manual_pointer = event.position()
        self.look_at_local(event.position())
        super().mouseMoveEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            if not t.reduced_motion():
                self._bounce = 1.0
                self.trigger_blink()
            self.clicked.emit()
        super().mousePressEvent(event)

    # -- animation step
    def _step(self) -> None:
        if t.reduced_motion():
            self._timer.stop()
            self.blink = 0.0
            self._gaze_x, self._gaze_y = DEFAULT_GAZE
            self._target_gaze_x, self._target_gaze_y = DEFAULT_GAZE
            self.update()
            return

        self.frames += 1
        self._ticks += 1
        self.phase = (self.phase + 0.045) % (2 * math.pi)

        if self.isVisible():
            now_cursor = QCursor.pos()
            if self._last_cursor is not None and now_cursor != self._last_cursor:
                self._manual_pointer = None
            self._last_cursor = now_cursor
            if self._manual_pointer is None:
                cursor_local = QPointF(self.mapFromGlobal(now_cursor))
                self._update_target_from_local(cursor_local)

        # Smooth exponential gaze easing
        self._gaze_x += (self._target_gaze_x - self._gaze_x) * 0.22
        self._gaze_y += (self._target_gaze_y - self._gaze_y) * 0.22

        # Friendly click bounce decay
        if self._bounce > 0.01:
            self._bounce *= 0.80
        else:
            self._bounce = 0.0

        # Periodic natural blink (~4s cadence, occasional gentle double-blink)
        if self._manual_blink_ticks > 0:
            step = 8 - self._manual_blink_ticks
            self.blink = math.sin((step / 7.0) * math.pi)
            self._manual_blink_ticks -= 1
        else:
            cycle = self._ticks % 132
            if cycle < 8:
                self.blink = math.sin((cycle / 7.0) * math.pi)
            elif 16 <= cycle < 23 and (self._ticks // 132) % 3 == 1:
                self.blink = math.sin(((cycle - 16) / 6.0) * math.pi)
            else:
                self.blink = 0.0
        self.update()

    # -- painting
    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width()
        u = w / 150.0                                  # design grid: 150 wide
        active = self.animating
        bob = (math.sin(self.phase) * 2.4 - self._bounce * 4.5) * u if active else 0.0
        tilt = (math.sin(self.phase * 0.5) * 1.4 + self._gaze_x * 4.2) if active else 0.0
        p.scale(u, u)

        # Ground shadow
        shadow = QRadialGradient(QPointF(75, 160), 46)
        shadow.setColorAt(0, QColor(37, 99, 235, 58 if self._hovered else 48))
        shadow.setColorAt(1, QColor(37, 99, 235, 0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(shadow)
        p.drawEllipse(QPointF(75, 160), 46 - bob * 0.3, 7)

        p.translate(0, bob)
        self._body(p)
        p.save()
        p.translate(76, 78)
        p.rotate(-8.5 + tilt)                          # upward-looking 3D posture + subtle cursor turn
        p.translate(-76, -78)
        self._head(p)
        p.restore()
        p.end()

    def _body(self, p: QPainter) -> None:
        # Legs
        for x in (56, 80):
            r = QRectF(x, 128, 17, 26)
            p.setBrush(_grad("#33599A", "#182D54", r))
            p.setPen(Qt.PenStyle.NoPen)
            p.drawRoundedRect(r, 8, 8)
        # Arms (subtle wave offset with phase)
        wave = math.sin(self.phase * 0.8) * 3.0 if self.animating else 0.0
        for x, a in ((34, 14 + wave), (110, -14 - wave * 0.5)):
            p.save()
            p.translate(x + 7, 100)
            p.rotate(a)
            r = QRectF(-7, -4, 14, 36)
            p.setBrush(_grad("#3B64AA", "#1C3461", r))
            p.drawRoundedRect(r, 7, 7)
            p.restore()
        # Torso
        r = QRectF(46, 88, 60, 50)
        p.setBrush(_grad("#436FB8", "#1B335F", r))
        p.drawRoundedRect(r, 22, 22)
        shine = QPainterPath()
        shine.addRoundedRect(QRectF(52, 92, 20, 36), 10, 10)
        p.setBrush(QColor(255, 255, 255, 38))
        p.drawPath(shine)
        # Chest core glow (brightens subtly on hover)
        glow_r = 11.5 if self._hovered else 9.5
        glow = QRadialGradient(QPointF(80, 116), glow_r)
        glow.setColorAt(0, QColor("#93D5FF"))
        glow.setColorAt(1, QColor(37, 99, 235, 0))
        p.setBrush(glow)
        p.drawEllipse(QPointF(80, 116), glow_r, glow_r)
        p.setBrush(QColor("#E0F2FE"))
        p.drawEllipse(QPointF(80, 116), 2.8, 2.8)

    def _head(self, p: QPainter) -> None:
        gx = self._gaze_x if self.animating else DEFAULT_GAZE[0]
        gy = self._gaze_y if self.animating else DEFAULT_GAZE[1]

        # Antenna with glowing Royal Blue -> Ice-White orb
        p.setPen(QPen(QColor("#223B68"), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        tip = QPointF(108 + gx * 2.0, 20)
        p.drawLine(QPointF(100, 36), tip)
        orb = QRadialGradient(QPointF(tip.x() - 1, tip.y() - 1), 8.5 if self._hovered else 7.5)
        orb.setColorAt(0, QColor("#FFFFFF"))
        orb.setColorAt(0.35, QColor("#7DD3FC"))
        orb.setColorAt(1, QColor("#2563EB"))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(orb)
        p.drawEllipse(tip, 6.8 if self._hovered else 6.3, 6.8 if self._hovered else 6.3)

        # 3D-style Cobalt/Royal Blue helmet shell with specular rim
        shell = QRectF(24, 30, 104, 70)
        p.setBrush(_grad("#4A75BE", "#1B335E", shell))
        p.drawRoundedRect(shell, 30, 30)
        rim = QPainterPath()
        rim.addRoundedRect(shell.adjusted(1.5, 1.5, -1.5, -1.5), 28, 28)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor(255, 255, 255, 78), 1.6))
        p.drawPath(rim)

        # Glossy obsidian visor
        visor = QRectF(32 + gx * 1.4, 38 + gy * 0.8, 88, 52)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(_grad("#0A1324", "#02050C", visor))
        p.drawRoundedRect(visor, 24, 24)
        sheen = QPainterPath()
        sheen.addRoundedRect(QRectF(visor.left() + 6, visor.top() + 4, 52, 12), 6, 6)
        p.setBrush(QColor(255, 255, 255, 24))
        p.drawPath(sheen)

        # Expressive visor eyes tracking cursor gaze + smooth blink
        open_ = max(0.08, 1.0 - 0.90 * self.blink)
        dx = gx * 6.8
        dy = gy * 4.5
        for cx_base in (56.0, 96.0):
            cx = cx_base + dx
            cy = 61.0 + dy
            eye_w = 19.0
            eye_h = 16.0 * open_

            # Subtle Royal Blue eye bloom
            bloom = QRadialGradient(QPointF(cx, cy), 14.0)
            bloom.setColorAt(0, QColor(96, 165, 250, 95))
            bloom.setColorAt(1, QColor(37, 99, 235, 0))
            p.setBrush(bloom)
            p.drawEllipse(QPointF(cx, cy), 14.0, 12.0)

            # Main glowing eye capsule / upward arch
            if open_ > 0.25:
                eye_rect = QRectF(cx - eye_w / 2, cy - eye_h / 2, eye_w, eye_h)
                p.setBrush(QColor("#F0F8FF"))
                p.drawRoundedRect(eye_rect, min(eye_w, eye_h) * 0.45, min(eye_w, eye_h) * 0.45)
                # Subtle sky-blue iris tint tracking gaze edge
                pupil_r = 3.2
                px = cx + gx * 2.2
                py = cy + gy * 1.4
                p.setBrush(QColor("#60A5FA"))
                p.drawEllipse(QPointF(px, py), pupil_r, pupil_r)
                p.setBrush(QColor("#FFFFFF"))
                p.drawEllipse(QPointF(px - 1.0, py - 1.2), 1.3, 1.3)
            else:
                # Crisp closed blink arc
                p.setPen(QPen(QColor("#E0F2FE"), 2.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                p.drawLine(QPointF(cx - 8.5, cy), QPointF(cx + 8.5, cy))
                p.setPen(Qt.PenStyle.NoPen)

        # Subtle friendly visor smile / status bar
        smile = QPainterPath()
        sx = 76.0 + dx * 0.55
        sy = 77.0 + dy * 0.45
        smile.moveTo(sx - 12, sy)
        smile.quadTo(sx, sy + (3.8 if self._hovered else 2.4), sx + 12, sy)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor(147, 197, 253, 190), 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawPath(smile)

        # Side ear pod
        p.setPen(Qt.PenStyle.NoPen)
        pod = QRectF(118, 54, 12, 22)
        p.setBrush(_grad("#406BB4", "#1A325C", pod))
        p.drawRoundedRect(pod, 6, 6)
