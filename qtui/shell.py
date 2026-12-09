"""Navigation rail and header bar."""
from __future__ import annotations

import getpass

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPalette, QPen
from PySide6.QtWidgets import (QAbstractButton, QCheckBox, QFrame, QHBoxLayout, QLabel, QLineEdit, QPushButton,
                               QSizePolicy, QVBoxLayout, QWidget)

from core import __version__, osinfo

from . import assets
from . import theme as t
from .glass import GlassCard, NeuWell
from .widgets import Badge, primary

CHECK_LABEL = "Check for updates"
NAV = [
    ("DIAGNOSTICS", [("dashboard", "Dashboard"), ("scan", "Full 360° Scan"),
                     ("topology", "Topology"), ("watch", "Watch Mode"), ("compare", "Compare PCs")]),
    ("ASSISTANT", [("assistant", "AI Assistant")]),
    ("TOOLS", [("nmap", "Nmap Scanner"), ("wireshark", "Wireshark / TShark"), ("connectors", "API Connectors")]),
    ("REPORTS", [("export", "Export & Reports")]),
]


def user_name() -> str:
    try:
        name = getpass.getuser()
    except Exception:
        name = ""
    return (name or "there").upper()[:18]


class NavButton(QAbstractButton):
    """Pill with an icon, a label and a chevron when active."""

    def __init__(self, key: str, label: str, parent=None):
        super().__init__(parent)
        self.key = key
        self.setText(label)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(34)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setFont(t.font(9.5))
        self._hover = False

    def enterEvent(self, e):
        self._hover = True
        self.update()

    def leaveEvent(self, e):
        self._hover = False
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        on = self.isChecked()
        r = QRectF(self.rect()).adjusted(1.5, 1.5, -1.5, -1.5)
        if on:
            grad = QLinearGradient(r.topLeft(), r.bottomRight())
            grad.setColorAt(0, QColor("#EBF2FF"))
            grad.setColorAt(1, QColor("#DCE8FE"))
            p.setBrush(grad)
            p.setPen(QPen(QColor("#93B8F8"), 1.0))
            p.drawRoundedRect(r, t.RADIUS_PILL, t.RADIUS_PILL)
            p.setPen(QPen(QColor(255, 255, 255, 220), 1.0))
            p.drawLine(QPointF(r.left() + 8, r.top() + 1.2), QPointF(r.right() - 8, r.top() + 1.2))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(t.ACCENT))
            p.drawRoundedRect(QRectF(r.left() + 4, r.top() + 7, 3.2, r.height() - 14), 1.6, 1.6)
        elif self._hover:
            p.setBrush(QColor(t.HOVER))
            p.setPen(QPen(QColor(t.BORDER), 1.0))
            p.drawRoundedRect(r, t.RADIUS_PILL, t.RADIUS_PILL)
        color = t.ACCENT_HOVER if on else t.TEXT_2
        p.drawPixmap(14, (self.height() - 18) // 2, assets.icon(self.key, color).pixmap(QSize(18, 18)))
        f = t.font(9.5, bold=on)
        p.setFont(f)
        p.setPen(QColor(color))
        text_rect = QRectF(42, 0, max(10, self.width() - (70 if on else 52)), self.height())
        label = p.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideRight, int(text_rect.width()))
        p.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter, label)
        if on:
            p.setFont(t.font(13, bold=True))
            p.drawText(QRectF(self.width() - 26, 0, 16, self.height() - 2), Qt.AlignmentFlag.AlignCenter, "›")
        p.end()


class Sidebar(GlassCard):
    selected = Signal(str)
    check_updates = Signal()
    verify = Signal()
    auto_updates_changed = Signal(bool)

    def __init__(self, auto_updates: bool, parent=None):
        super().__init__(parent, radius=t.RADIUS_HERO, pad=12, fill_top="#FFFFFF", fill_bottom="#F4F7FB")
        self.setFixedWidth(240 + t.SHADOW * 2)
        col = QVBoxLayout(self)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(1)
        brand = QHBoxLayout()
        brand.setSpacing(10)
        mark = QLabel()
        mark.setPixmap(assets.logo(36))
        mark.setFixedSize(38, 38)
        mark.setScaledContents(True)
        brand.addWidget(mark)
        name = QLabel("NetGit")
        name.setFont(t.font(13.5, bold=True))
        name.setStyleSheet(f"color:{t.TEXT};")
        brand.addWidget(name)
        brand.addStretch()
        col.addLayout(brand)
        self.buttons: dict[str, NavButton] = {}
        for group, items in NAV:
            label = QLabel(group)
            label.setFont(t.font(7.5, bold=True))
            label.setStyleSheet(f"color:{t.MUTED}; padding-left:10px; padding-top:8px;")
            col.addWidget(label)
            for key, text in items:
                button = NavButton(key, text)
                button.clicked.connect(lambda _=False, k=key: self.selected.emit(k))
                col.addWidget(button)
                self.buttons[key] = button
        col.addStretch()
        card = NeuWell(radius=14, pad=10, fill_top="#ECF2FA", fill_bottom="#F6F9FE")
        inner = QVBoxLayout(card)
        inner.setContentsMargins(0, 0, 0, 0)
        inner.setSpacing(2)
        top = QHBoxLayout()
        self.version_badge = Badge(f"v{__version__}", t.INFO)
        top.addWidget(self.version_badge)
        top.addStretch()
        ro = QLabel("Read-only")
        ro.setFont(t.font(8))
        ro.setStyleSheet(f"color:{t.MUTED}; border:none;")
        top.addWidget(ro)
        inner.addLayout(top)
        self.update_button = self._link(CHECK_LABEL, t.ACCENT, True)
        self.update_button.clicked.connect(self.check_updates)
        self.verify_button = self._link("Verify a download…", t.TEXT_2, False)
        self.verify_button.clicked.connect(self.verify)
        inner.addWidget(self.update_button)
        inner.addWidget(self.verify_button)
        self.auto_updates = QCheckBox("Check at startup")
        self.auto_updates.setChecked(auto_updates)
        self.auto_updates.setFont(t.font(8.5))
        self.auto_updates.setCursor(Qt.CursorShape.PointingHandCursor)
        pal = self.auto_updates.palette()
        pal.setColor(QPalette.ColorRole.WindowText, QColor(t.MUTED))
        pal.setColor(QPalette.ColorRole.Text, QColor(t.MUTED))
        self.auto_updates.setPalette(pal)
        self.auto_updates.toggled.connect(self.auto_updates_changed)
        inner.addWidget(self.auto_updates)
        col.addWidget(card)

    def _link(self, text, color, bold):
        b = QPushButton(text)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        b.setFlat(True)
        b.setStyleSheet(f"QPushButton {{ border:none; background:transparent; color:{color}; text-align:left; "
                        f"padding:2px 4px; min-height:22px; font-weight:{'700' if bold else '500'}; }}"
                        f"QPushButton:hover {{ background:{t.HOVER}; border-radius:8px; }}")
        return b

    def select(self, key: str):
        for name, button in self.buttons.items():
            button.setChecked(name == key)


class Pill(NeuWell):
    def __init__(self, label: str, parent=None):
        super().__init__(parent, radius=13, pad=0, fill_top="#EDF2FA", fill_bottom="#F7FAFE")
        col = QVBoxLayout(self)
        col.setContentsMargins(12, 5, 12, 6)
        col.setSpacing(0)
        cap = QLabel(label)
        cap.setFont(t.font(7))
        cap.setStyleSheet(f"color:{t.MUTED}; border:none; background:transparent; font-weight:600;")
        self.value = QLabel("Detecting…")
        self.value.setFont(t.font(9.5, bold=True))
        self.value.setStyleSheet("border:none; background:transparent;")
        self.value.setMinimumWidth(10)
        col.addWidget(cap)
        col.addWidget(self.value)

    def set(self, text: str):
        self.value.setText(text if len(text) <= 34 else text[:33] + "…")
        self.value.setToolTip(text)


class Header(GlassCard):
    FIELDS = [("hostname", "HOSTNAME"), ("os", "OPERATING SYSTEM"), ("adapter", "ACTIVE ADAPTER"),
              ("local_ip", "LOCAL IP")]
    run_clicked = Signal()
    refresh_clicked = Signal()
    search_changed = Signal(str)

    def __init__(self, elevated: bool | None, parent=None):
        super().__init__(parent, radius=t.RADIUS_HERO, pad=10, fill_top="#FFFFFF", fill_bottom="#F4F8FE")
        self.user = user_name()
        col = QVBoxLayout(self)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(6)
        top = QHBoxLayout()
        self.greeting = QLabel(f"{self.user}  ·  Detecting…")
        self.greeting.setFont(t.font(11, bold=True))
        self.greeting.setMinimumWidth(10)
        top.addWidget(self.greeting)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search checks: dns, firewall, fail…")
        self.search.setClearButtonEnabled(True)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(200)
        self._timer.timeout.connect(lambda: self.search_changed.emit(self.search.text().strip()))
        self.search.textChanged.connect(lambda _: self._timer.start())
        top.addWidget(self.search, 1)
        self.run_button = primary(QPushButton("Run Full 360° Scan"))
        self.run_button.clicked.connect(self.run_clicked)
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh_clicked)
        top.addWidget(self.run_button)
        top.addWidget(self.refresh_button)
        col.addLayout(top)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.pills: dict[str, Pill] = {}
        for key, label in self.FIELDS:
            self.pills[key] = Pill(label)
            row.addWidget(self.pills[key], 1)
        self.badge = None
        if elevated is not None:
            on_word, off_word = osinfo.elevation_words()
            self.badge = Badge(on_word if elevated else off_word, t.PASS if elevated else t.WARN)
            row.addWidget(self.badge)
        col.addLayout(row)

    def update_info(self, info: dict):
        for key, pill in self.pills.items():
            text = str(info.get(key) or "Unknown")
            pill.set(text.replace("Microsoft ", "") if key == "os" else text)
        system = str(info.get("os") or "").replace("Microsoft ", "")
        self.greeting.setText(f"{self.user}  ·  {system}" if system else self.user)
