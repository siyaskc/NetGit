"""Small reusable widgets: status badge, animated progress ring, flow of pills."""
from __future__ import annotations

from PySide6.QtCore import Property, QEasingCurve, QPropertyAnimation, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QLabel, QPushButton, QSizePolicy, QWidget

from . import theme as t


class Badge(QLabel):
    def __init__(self, text: str, colors: tuple[str, str], parent=None):
        super().__init__(text, parent)
        self.setFont(t.font(8.5, bold=True))
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFixedHeight(20)
        self.set_colors(colors)

    def set_colors(self, colors):
        self.setStyleSheet(f"background:{colors[0]}; color:{colors[1]}; border-radius:10px; padding:0 10px;")

    def set(self, text, colors):
        self.setText(text)
        self.set_colors(colors)


def primary(button: QPushButton) -> QPushButton:
    button.setProperty("primary", True)
    return button


class ProgressRing(QWidget):
    """Anti-aliased ring: `#2563EB` arc over a soft track, bold percentage and a caption.

    `set_fraction()` glides to the new value (about 60 fps, eased); with NETGIT_NO_EFFECTS=1 it jumps."""

    def __init__(self, size: int = 124, thickness: int = 10, caption: str = "ready", parent=None):
        super().__init__(parent)
        self.thickness, self.caption = thickness, caption
        self._fraction = 0.0
        self._target = 0.0
        self.setFixedSize(size, size)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self._anim = QPropertyAnimation(self, b"fraction", self)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def sizeHint(self) -> QSize:
        return self.size()

    def get_fraction(self) -> float:
        return self._fraction

    def _set(self, value: float) -> None:
        self._fraction = min(max(value, 0.0), 1.0)
        self.update()

    fraction = Property(float, get_fraction, _set)

    @property
    def target(self) -> float:
        return self._target

    @property
    def animating(self) -> bool:
        return self._anim.state() == QPropertyAnimation.State.Running

    def percent(self) -> int:
        return round(self._fraction * 100)

    def set_fraction(self, value: float, caption: str | None = None, animate: bool = True) -> None:
        value = min(max(value, 0.0), 1.0)
        if caption is not None:
            self.caption = caption
        self._anim.stop()
        self._target = value
        if animate and t.effects_enabled() and self.isVisible() and abs(value - self._fraction) > 0.002:
            self._anim.setDuration(320)
            self._anim.setStartValue(self._fraction)
            self._anim.setEndValue(value)
            self._anim.start()
        else:
            self._set(value)

    def reset(self, caption: str = "ready") -> None:
        self.set_fraction(0.0, caption, animate=False)

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pad = self.thickness / 2 + 2
        rect = QRectF(pad, pad, self.width() - 2 * pad, self.height() - 2 * pad)
        track = QPen(QColor(t.ACCENT_SOFT), self.thickness)
        p.setPen(track)
        p.drawEllipse(rect)
        if self._fraction > 0.001:
            arc = QPen(QColor(t.ACCENT), self.thickness)
            arc.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(arc)
            p.drawArc(rect, 90 * 16, int(-self._fraction * 360 * 16))
        p.setPen(QColor(t.TEXT))
        p.setFont(t.font(self.width() / 8.2, bold=True))
        p.drawText(QRectF(0, self.height() * 0.30, self.width(), self.height() * 0.24),
                   Qt.AlignmentFlag.AlignCenter, f"{self.percent()}%")
        p.setPen(QColor(t.MUTED))
        p.setFont(t.font(max(7.5, self.width() / 15)))
        p.drawText(QRectF(0, self.height() * 0.53, self.width(), self.height() * 0.16),
                   Qt.AlignmentFlag.AlignCenter, self.caption)
        p.end()


def thin_bar(parent=None):
    """Slim determinate progress bar (0..1000)."""
    from PySide6.QtWidgets import QProgressBar
    bar = QProgressBar(parent)
    bar.setRange(0, 1000)
    bar.setTextVisible(False)
    bar.setFixedHeight(8)
    bar.setStyleSheet(f"QProgressBar {{ background:{t.SUBTLE}; border:1px solid {t.BORDER}; border-radius:4px; }} "
                      f"QProgressBar::chunk {{ background:{t.ACCENT}; border-radius:3px; }}")
    return bar


def set_clipboard(text: str) -> None:
    from PySide6.QtGui import QGuiApplication
    QGuiApplication.clipboard().setText(text)
