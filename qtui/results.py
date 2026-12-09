"""Result cards: collapsible check results, the AI root-cause banner and the KPI tiles."""
from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget)

from . import theme as t
from .glass import GlassCard
from .widgets import Badge

KPI = (("PASS", "PASS"), ("WARN", "WARN"), ("FAIL", "FAIL"), ("INFO", "INFO"), ("SKIP", "SKIPPED"))


def wrap_label(text: str, size: float = 9.5, color: str = t.TEXT_2, mono: bool = False, bold: bool = False) -> QLabel:
    label = QLabel(text)
    label.setWordWrap(True)
    label.setFont(t.font(size, bold=bold, mono=mono))
    label.setStyleSheet(f"color:{color}; border:none; background:transparent;")
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
    return label


def copy_button(text_to_copy: str, label: str = "Copy Fix Command") -> QPushButton:
    """Copies to the clipboard; NetGit never executes the command."""
    button = QPushButton(label)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    button.setFixedHeight(28)
    button.setStyleSheet(f"QPushButton {{ background:#EFF6FF; border:1px solid {t.ACCENT_BORDER}; border-radius:8px; "
                         f"color:{t.ACCENT_HOVER}; padding:0 12px; min-height:26px; font-weight:600; }}"
                         f"QPushButton:hover {{ background:{t.ACCENT_SOFT}; }}")

    def copy():
        QGuiApplication.clipboard().setText(text_to_copy)
        button.setText("Copied ✓")
        button.setStyleSheet(button.styleSheet().replace("#EFF6FF", t.PASS[0]).replace(t.ACCENT_HOVER, t.PASS[1]))
    button.clicked.connect(copy)
    return button


def command_box(command: str, caption: str = "Command  ·  review before running; NetGit never runs it") -> QFrame:
    box = QFrame()
    box.setObjectName("cmd")
    box.setStyleSheet(f"QFrame#cmd {{ background:{t.SUBTLE}; border:none; border-radius:8px; }}")
    col = QVBoxLayout(box)
    col.setContentsMargins(12, 8, 12, 10)
    col.setSpacing(4)
    col.addWidget(wrap_label(caption, 8, t.MUTED))
    col.addWidget(wrap_label(command, 9.5, t.TEXT, mono=True))
    return box


class ResultCard(GlassCard):
    """One check: status badge, title and summary; click to expand details, advice and the fix command."""
    toggled = Signal(bool)

    def __init__(self, result, expanded: bool = False, copy_label: str = "Copy Fix Command", caption: str = "",
                 footer: str = "", parent=None):
        super().__init__(parent, radius=14, pad=10, elevation=5)
        self.result = result
        col = QVBoxLayout(self)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(0)
        self.head = QWidget()
        self.head.setCursor(Qt.CursorShape.PointingHandCursor)
        row = QHBoxLayout(self.head)
        row.setContentsMargins(0, 2, 0, 2)
        row.setSpacing(10)
        self.chevron = QLabel("▸")
        self.chevron.setFixedWidth(14)
        self.chevron.setStyleSheet(f"color:{t.MUTED}; border:none;")
        row.addWidget(self.chevron)
        status = result.status.value
        badge = Badge(status, t.STATUS[status])
        badge.setFixedWidth(56)
        row.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
        text = QVBoxLayout()
        text.setSpacing(1)
        text.addWidget(wrap_label(result.title, 10.5, t.TEXT, bold=True))
        text.addWidget(wrap_label(result.summary, 9.5, t.TEXT_2))
        row.addLayout(text, 1)
        if result.fix_command:
            row.addWidget(copy_button(result.fix_command, copy_label), 0, Qt.AlignmentFlag.AlignTop)
        col.addWidget(self.head)
        self.body = QWidget()
        inner = QVBoxLayout(self.body)
        inner.setContentsMargins(24, 8, 0, 4)
        inner.setSpacing(8)
        if result.details:
            inner.addWidget(wrap_label("\n".join(result.details)))
        if result.recommendation:
            inner.addWidget(wrap_label("Recommended solution", 9.5, t.TEXT, bold=True))
            inner.addWidget(wrap_label(result.recommendation))
        if result.fix_command:
            inner.addWidget(command_box(result.fix_command))
        inner.addWidget(wrap_label(f"{result.layer}  ·  {result.duration_ms} ms", 8, t.MUTED))
        col.addWidget(self.body)
        self.expanded = expanded
        self.body.setVisible(expanded)
        self.chevron.setText("▾" if expanded else "▸")
        self.head.mousePressEvent = self._click
        self._anim = None

    def _click(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.set_expanded(not self.expanded)

    def set_expanded(self, expanded: bool) -> None:
        self.expanded = expanded
        self.chevron.setText("▾" if expanded else "▸")
        self.body.setVisible(expanded)
        self.toggled.emit(expanded)


class Kpis(QWidget):
    """PASS / WARN / FAIL / INFO / SKIPPED tiles."""

    def __init__(self, parent=None):
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        self.values: dict[str, QLabel] = {}
        for key, label in KPI:
            card = GlassCard(radius=14, pad=8, elevation=6)
            inner = QVBoxLayout(card)
            inner.setContentsMargins(0, 0, 0, 0)
            inner.setSpacing(2)
            badge = Badge(label, t.STATUS[key])
            inner.addWidget(badge, 0, Qt.AlignmentFlag.AlignLeft)
            value = QLabel("–")
            value.setFont(t.font(20, bold=True))
            value.setStyleSheet("border:none;")
            inner.addWidget(value)
            row.addWidget(card, 1)
            self.values[key] = value

    def set_counts(self, counts: dict | None) -> None:
        for key, label in self.values.items():
            label.setText(str(counts.get(key, 0)) if counts else "–")


class Banner(GlassCard):
    """AI Root-Cause Summary."""

    def __init__(self, analysis, show_steps: bool = True, partial: bool = False, parent=None):
        super().__init__(parent, radius=t.RADIUS, pad=14, fill_top="#F0F6FF", fill_bottom="#E6F0FE", elevation=6)
        self.analysis = analysis
        col = QVBoxLayout(self)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(8)
        head = QHBoxLayout()
        title = QLabel("AI Root-Cause Summary")
        title.setFont(t.font(12, bold=True))
        title.setStyleSheet(f"color:{t.ACCENT_HOVER}; border:none;")
        head.addWidget(title)
        label, colors = t.VERDICT[analysis.verdict]
        head.addWidget(Badge(label, colors))
        if partial:
            head.addWidget(Badge("PARTIAL SCAN", t.WARN))
        head.addStretch()
        head.addWidget(copy_button(self.as_text(), "Copy Summary"))
        col.addLayout(head)
        col.addWidget(wrap_label(analysis.summary, 11, t.TEXT))
        steps = analysis.steps if show_steps else []
        if steps:
            panel = QFrame()
            panel.setObjectName("steps")
            panel.setStyleSheet("QFrame#steps { background:#FFFFFF; border:1px solid #DCE8FD; border-radius:12px; }")
            inner = QVBoxLayout(panel)
            inner.setContentsMargins(14, 10, 14, 12)
            inner.addWidget(wrap_label("Step-by-Step Recommended Solutions", 10, t.TEXT, bold=True))
            for number, step in enumerate(steps, 1):
                line = QHBoxLayout()
                line.setSpacing(8)
                line.addWidget(Badge(str(number), t.INFO), 0, Qt.AlignmentFlag.AlignTop)
                line.addWidget(wrap_label(step, 10, t.TEXT_2), 1)
                inner.addLayout(line)
            command = analysis.primary.fix_command if analysis.primary else ""
            if command:
                inner.addWidget(command_box(command))
                inner.addWidget(copy_button(command), 0, Qt.AlignmentFlag.AlignRight)
            col.addWidget(panel)
        if show_steps and analysis.secondary:
            col.addWidget(wrap_label("ALSO NOTED", 8, t.MUTED, bold=True))
            col.addWidget(wrap_label("\n".join(
                f"•  {d.title} ({d.severity.name.title()}): {d.cause}" for d in analysis.secondary), 10))
        col.addWidget(wrap_label("Offline rule-based analysis  ·  Read-only: nothing on this PC was changed", 8,
                                 t.MUTED))

    def as_text(self) -> str:
        steps = "\n".join(f"{n}. {s}" for n, s in enumerate(self.analysis.steps, 1))
        return f"{self.analysis.summary}\n\n{steps}".strip()


class SectionLabel(QLabel):
    def __init__(self, text: str, note: str = "", parent=None):
        super().__init__(text.upper() + (f"   ·   {note}" if note else ""), parent)
        self.setFont(t.font(8, bold=True))
        self.setStyleSheet(f"color:{t.MUTED}; padding:8px 4px 0 4px;")
