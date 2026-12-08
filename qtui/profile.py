"""Scan Profile & Modules card: preset pills, module checkboxes and optional targets."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout,
                               QWidget)

from core import profiles

from . import theme as t
from .glass import GlassCard

TARGET_FIELDS = (
    ("sweep", "LAN sweep subnet", "Blank = this PC's subnet"),
    ("tls", "Extra TLS hosts", "intranet.company.com:443"),
    ("sites", "Websites to audit", "www.company.com"),
    ("smb", "File server (TCP 445)", "Optional host or IP"),
    ("rdp", "RDP host (TCP 3389)", "Optional host or IP"),
)


def link(text: str) -> QPushButton:
    b = QPushButton(text)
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
        col.setSpacing(6)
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
            b = QPushButton(label)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(lambda _=False, k=key: self.apply_preset(k))
            pills.addWidget(b)
            self.pills[key] = b
        pills.addStretch()
        col.addLayout(pills)

        self.body = QWidget()
        grid = QGridLayout(self.body)
        grid.setContentsMargins(0, 4, 0, 0)
        grid.setHorizontalSpacing(20)
        self.boxes: dict[str, QCheckBox] = {}
        for column, group in enumerate(profiles.GROUPS):
            stack = QVBoxLayout()
            stack.setSpacing(4)
            cap = QLabel(group.upper())
            cap.setFont(t.font(7.5, bold=True))
            cap.setStyleSheet(f"color:{t.MUTED}")
            stack.addWidget(cap)
            for module in (m for m in profiles.MODULES if m.group == group):
                box = QCheckBox(module.label)
                box.setChecked(module.key in profiles.IT_DEFAULT)
                box.toggled.connect(self.refresh)
                stack.addWidget(box)
                self.boxes[module.key] = box
            stack.addStretch()
            grid.addLayout(stack, 0, column)
            grid.setColumnStretch(column, 1)
        self.targets_button = link("")
        self.targets_button.clicked.connect(lambda: self.set_targets(not self.targets_open))
        grid.addWidget(self.targets_button, 1, 0, 1, 3, Qt.AlignmentFlag.AlignLeft)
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
        grid.addWidget(self.targets, 2, 0, 1, 3)
        col.addWidget(self.body)
        self.consent = QCheckBox("I am authorized to scan this network (required for the Port & LAN Sweep).")
        self.consent.setStyleSheet(f"background:{t.WARN[0]}; color:{t.WARN[1]}; padding:6px 10px; border-radius:8px;")
        self.consent.toggled.connect(lambda _: self._show_consent())
        col.addWidget(self.consent)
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
            on = key == active
            b.setStyleSheet(
                f"QPushButton {{ border-radius:14px; min-height:26px; padding:0 14px; "
                f"background:{t.ACCENT if on else '#FFFFFF'}; color:{'#FFFFFF' if on else t.TEXT_2}; "
                f"border:1px solid {t.ACCENT if on else t.BORDER_STRONG}; }}"
                f"QPushButton:hover {{ background:{t.ACCENT_HOVER if on else t.HOVER}; }}")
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
        self.consent.setVisible(self.boxes["sweep"].isChecked() and (self.expanded or not self.authorized))

    def set_expanded(self, expanded: bool) -> None:
        self.expanded = expanded
        self.body.setVisible(expanded)
        self.toggle_button.setText("Hide modules  ▴" if expanded else "Show modules  ▾")
        if hasattr(self, "consent"):
            self._show_consent()

    def set_targets(self, opened: bool) -> None:
        self.targets_open = opened
        self.targets.setVisible(opened)
        self.targets_button.setText(("▾" if opened else "▸") + "  Targets & options (optional)")

    def text(self, name: str) -> str:
        return self.entries[name].text().strip()
