"""Compare PCs: two JSON reports side by side."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from core.compare import compare_reports, load_report
from core.export import build_payload

from . import theme as t
from .glass import GlassCard
from .page_base import Page
from .results import wrap_label
from .scan_page import ResultsList
from .widgets import Badge, primary


class DiffCard(GlassCard):
    def __init__(self, diff, parent=None):
        super().__init__(parent, radius=14, pad=10, elevation=5)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)
        badge = Badge("KEY" if diff.important else "DIFF", t.FAIL if diff.important else t.INFO)
        badge.setFixedWidth(52)
        row.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
        first = QVBoxLayout()
        first.addWidget(wrap_label(diff.title, 10, t.TEXT, bold=True))
        first.addWidget(wrap_label(diff.item, 9.5, t.MUTED))
        row.addLayout(first, 3)
        for name, value in (("PC A", diff.left), ("PC B", diff.right)):
            side = QVBoxLayout()
            side.addWidget(wrap_label(name, 8, t.MUTED, bold=True))
            side.addWidget(wrap_label(value, 9.5, t.TEXT_2))
            row.addLayout(side, 3)


class ComparePage(Page):
    title = "Compare PCs"
    subtitle = "Put a broken PC next to a working one and see exactly what differs"

    def __init__(self, app, key=""):
        super().__init__(app, key)
        panel = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        grid = QGridLayout(panel)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setColumnStretch(1, 1)
        self.reports: dict[str, dict] = {}
        self.labels: dict[str, QLabel] = {}
        for row, (side, title) in enumerate((("a", "PC A (problem)"), ("b", "PC B (working)"))):
            name = QLabel(title)
            name.setFont(t.font(10.5, bold=True))
            grid.addWidget(name, row, 0)
            label = QLabel("No report loaded")
            label.setStyleSheet(f"color:{t.MUTED}")
            label.setMinimumWidth(10)
            grid.addWidget(label, row, 1)
            self.labels[side] = label
            load = QPushButton("Load JSON…")
            load.clicked.connect(lambda _=False, s=side: self.browse(s))
            current = QPushButton("Use current scan")
            current.clicked.connect(lambda _=False, s=side: self.use_current(s))
            grid.addWidget(load, row, 2)
            grid.addWidget(current, row, 3)
        self.compare_button = primary(QPushButton("Compare"))
        self.compare_button.clicked.connect(self.compare)
        grid.addWidget(self.compare_button, 2, 0)
        self.message = wrap_label("Export a JSON report on each PC (Export & Reports), with anonymize turned off so "
                                  "values can be compared.", 9.5, t.MUTED)
        grid.addWidget(self.message, 2, 1, 1, 3)
        self.root.addWidget(panel)
        self.table = ResultsList()
        self.root.addWidget(self.table, 1)

    def _say(self, text: str, color: str = t.MUTED) -> None:
        self.message.setText(text)
        self.message.setStyleSheet(f"color:{color}; border:none; background:transparent;")

    def set_report(self, side: str, data: dict, source: str) -> None:
        self.reports[side] = data
        host = data.get("system", {}).get("hostname", "Unknown")
        self.labels[side].setText(f"{host}  ·  {source}")
        self.labels[side].setStyleSheet(f"color:{t.TEXT}")
        self.table.clear()

    def browse(self, side: str, path: str = "") -> None:
        if not path:
            path, _ = QFileDialog.getOpenFileName(self, "Open NetGit JSON report", "", "NetGit JSON report (*.json)")
        if not path:
            return
        try:
            self.set_report(side, load_report(path), path.replace("\\", "/").rsplit("/", 1)[-1])
        except ValueError as exc:
            self._say(str(exc), t.FAIL[1])

    def use_current(self, side: str) -> None:
        if not self.app.report:
            self._say("Run a scan on this PC first.", t.FAIL[1])
            return
        self.set_report(side, build_payload(self.app.report, self.app.analysis, anonymize=False), "current scan")

    def compare(self) -> None:
        self.table.clear()
        if len(self.reports) < 2:
            self._say("Load both reports first.", t.FAIL[1])
            return
        try:
            differences = compare_reports(self.reports["a"], self.reports["b"])
        except (KeyError, TypeError, AttributeError) as exc:
            self._say(f"A report is incomplete or damaged: {exc}", t.FAIL[1])
            return
        note = f"{len(differences)} difference(s). Rows marked KEY involve a failure or IP settings."
        if any(r.get("anonymized") for r in self.reports.values()):
            note += " Warning: anonymized placeholders cannot be compared reliably between PCs."
        self._say(note, t.TEXT_2)
        widgets = [DiffCard(d) for d in differences]
        if not widgets:
            empty = QLabel("No differences found in statuses or key settings.")
            empty.setStyleSheet(f"color:{t.MUTED}; padding:24px;")
            widgets = [empty]
        self.table.set_widgets(widgets)
