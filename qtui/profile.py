"""Scan Profile & Modules card: preset pills, split module groups (IT Support, Networking, Topology, Security), and optional targets."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import (QCheckBox, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout,
                               QWidget)

from core import profiles

from . import theme as t
from .glass import GlassCard, NeuWell

TARGET_FIELDS = (
    ("sweep", "LAN sweep subnet", "Blank = this PC's subnet"),
    ("tls", "Extra TLS hosts", "intranet.company.com:443"),
    ("sites", "Websites to audit", "www.company.com"),
    ("smb", "File server (TCP 445)", "Optional host or IP"),
    ("rdp", "RDP host (TCP 3389)", "Optional host or IP"),
)

GROUP_POSITIONS = {
    "IT Support": (0, 0),
    "Networking": (0, 1),
    "Security": (1, 0),
    "Topology": (1, 1),
}


def link(text: str) -> QPushButton:
    b = QPushButton(t.qt_text(text))
    b.setFlat(True)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    b.setStyleSheet(f"QPushButton {{ border:none; background:transparent; color:{t.ACCENT}; font-weight:700; "
                    f"min-height:22px; padding:0 6px; }} QPushButton:hover {{ background:{t.HOVER}; border-radius:8px; }}")
    return b


class ProfileCard(GlassCard):
    changed = Signal()

    def __init__(self, parent=None):
        super().__init__(parent, radius=t.RADIUS, pad=14, elevation=6)
        self.expanded, self.targets_open = True, False
        col = QVBoxLayout(self)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(8)
        head = QHBoxLayout()
        title = QLabel("Scan Profile & Modules")
        title.setFont(t.font(11, bold=True))
        head.addWidget(title)
        self.summary = QLabel()
        self.summary.setStyleSheet(f"color:{t.MUTED}")
        head.addWidget(self.summary, 1)
        self.toggle_button = link("")
        self.toggle_button.clicked.connect(lambda: self.set_expanded(not self.expanded))
        head.addWidget(self.toggle_button)
        col.addLayout(head)
        pills = QHBoxLayout()
        pills.setSpacing(6)
        self.pills: dict[str, QPushButton] = {}
        for key, (label, _) in profiles.PRESETS.items():
            b = QPushButton(t.qt_text(label))
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(lambda _=False, k=key: self.apply_preset(k))
            pills.addWidget(b)
            self.pills[key] = b
        pills.addStretch()
        col.addLayout(pills)

        self.body = QWidget()
        grid = QGridLayout(self.body)
        grid.setContentsMargins(0, 2, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        self.boxes: dict[str, QCheckBox] = {}
        self.sections: dict[str, NeuWell] = {}
        for index, group in enumerate(profiles.GROUPS):
            row, column = GROUP_POSITIONS.get(group, divmod(index, 2))
            section = NeuWell(radius=12, pad=10, fill_top="#EDF2FA", fill_bottom="#F6FAFE")
            stack = QVBoxLayout(section)
            stack.setContentsMargins(0, 0, 0, 0)
            stack.setSpacing(4)
            cap = QLabel(group.upper())
            cap.setFont(t.font(7.5, bold=True))
            cap.setStyleSheet(f"color:{t.ACCENT_HOVER if group in ('Networking', 'Topology') else t.MUTED}; "
                              "border:none; background:transparent;")
            stack.addWidget(cap)
            for module in (m for m in profiles.MODULES if m.group == group):
                box = QCheckBox(t.qt_text(module.label))
                box.setCursor(Qt.CursorShape.PointingHandCursor)
                box.setChecked(module.key in profiles.IT_DEFAULT)
                box.toggled.connect(self.refresh)
                stack.addWidget(box)
                self.boxes[module.key] = box
            stack.addStretch()
            grid.addWidget(section, row, column)
            grid.setColumnStretch(column, 1)
            self.sections[group] = section

        self.targets_button = link("")
        self.targets_button.clicked.connect(lambda: self.set_targets(not self.targets_open))
        grid.addWidget(self.targets_button, 2, 0, 1, 2, Qt.AlignmentFlag.AlignLeft)
        self.targets = QWidget()
        tg = QGridLayout(self.targets)
        tg.setContentsMargins(0, 0, 0, 0)
        self.entries: dict[str, QLineEdit] = {}
        for number, (name, label, hint) in enumerate(TARGET_FIELDS):
            row, column = divmod(number, 3)
            cell = QVBoxLayout()
            cap = QLabel(label.upper())
            cap.setFont(t.font(7.5, bold=True))
            cap.setStyleSheet(f"color:{t.MUTED}")
            entry = QLineEdit()
            entry.setPlaceholderText(hint)
            cell.addWidget(cap)
            cell.addWidget(entry)
            tg.addLayout(cell, row, column)
            self.entries[name] = entry
        grid.addWidget(self.targets, 3, 0, 1, 2)
        col.addWidget(self.body)

        self.consent_bar = QFrame()
        self.consent_bar.setObjectName("consentBar")
        self.consent_bar.setStyleSheet(
            f"QFrame#consentBar {{ background:{t.WARN[0]}; border:1px solid #F5D06B; border-radius:10px; }}"
        )
        bar_layout = QHBoxLayout(self.consent_bar)
        bar_layout.setContentsMargins(10, 5, 10, 5)
        self.consent = QCheckBox(t.qt_text("I am authorized to scan this network (required for the Port & LAN Sweep)."))
        self.consent.setCursor(Qt.CursorShape.PointingHandCursor)
        pal = self.consent.palette()
        pal.setColor(QPalette.ColorRole.WindowText, QColor(t.WARN[1]))
        pal.setColor(QPalette.ColorRole.Text, QColor(t.WARN[1]))
        self.consent.setPalette(pal)
        self.consent.toggled.connect(lambda _: self._show_consent())
        bar_layout.addWidget(self.consent)
        col.addWidget(self.consent_bar)

        self.set_targets(False)
        self.set_expanded(True)
        self.refresh()

    @property
    def authorized(self) -> bool:
        return self.consent.isChecked()

    def selected(self) -> list[str]:
        return [m.key for m in profiles.MODULES if self.boxes[m.key].isChecked()]

    def select(self, modules) -> None:
        wanted = set(modules)
        for key, box in self.boxes.items():
            box.blockSignals(True)
            box.setChecked(key in wanted)
            box.blockSignals(False)
        self.refresh()

    def apply_preset(self, key: str) -> None:
        self.select(profiles.PRESETS[key][1])

    def refresh(self, *_):
        chosen = self.selected()
        active = profiles.preset_for(chosen)
        for key, b in self.pills.items():
            b.setStyleSheet(t.pill_qss(checked=(key == active), min_height=26, radius=13, padding="0 13px"))
        name = profiles.PRESETS[active][0] if active else "Custom profile"
        checks = len(profiles.check_ids(chosen))
        engines = sum(1 for m in profiles.ordered(chosen) if m.stage)
        extra = f" + {engines} engine{'s' if engines != 1 else ''}" if engines else ""
        self.summary.setText(f"   {name}  ·  {len(chosen)} of {len(profiles.MODULES)} modules  ·  {checks} checks{extra}")
        if "sweep" not in chosen:
            self.consent.setChecked(False)
        self._show_consent()
        self.changed.emit()

    def _show_consent(self):
        show = self.boxes["sweep"].isChecked() and (self.expanded or not self.authorized)
        self.consent_bar.setVisible(show)
        self.consent.setVisible(show)

    def set_expanded(self, expanded: bool) -> None:
        self.expanded = expanded
        self.body.setVisible(expanded)
        self.toggle_button.setText("Hide modules  ▴" if expanded else "Show modules  ▾")
        if hasattr(self, "consent"):
            self._show_consent()

    def set_targets(self, opened: bool) -> None:
        self.targets_open = opened
        self.targets.setVisible(opened)
        self.targets_button.setText(t.qt_text(("▾" if opened else "▸") + "  Targets & options (optional)"))

    def text(self, name: str) -> str:
        return self.entries[name].text().strip()
