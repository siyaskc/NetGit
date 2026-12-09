"""Full 360° Scan page: profile, live ring card and the result cards."""
from __future__ import annotations

import time

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (QFileDialog, QFrame, QHBoxLayout, QLabel, QMenu, QPushButton, QScrollArea, QVBoxLayout,
                               QWidget)

from core import export as export_core
from core.netutil import is_valid_target
from engine.scan_plan import Targets, build_plan

from . import theme as t
from .glass import GlassCard
from .page_base import Page
from .profile import ProfileCard, link
from .results import Banner, ResultCard, SectionLabel
from .topology_widget import TopologySummaryCard
from .widgets import Badge, ProgressRing, primary

FILTERS = {"All": None, "Issues": ("FAIL", "WARN"), "Passed": ("PASS",), "Other": ("INFO", "SKIP")}
EXPORTS = (("PDF report (.pdf)", "pdf"), ("HTML report (.html)", "html"), ("Text file (.txt)", "txt"))


def section_note(results) -> str:
    counts: dict[str, int] = {}
    for item in results:
        counts[item.status.value] = counts.get(item.status.value, 0) + 1
    return "  ·  ".join(f"{counts[s]} {s.lower()}" for s in ("FAIL", "WARN", "PASS", "INFO", "SKIP") if s in counts)


class ResultsList(QScrollArea):
    """Scrolling column of cards over the page backdrop."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        self.viewport().setAutoFillBackground(False)
        self.holder = QWidget()
        self.holder.setObjectName("holder")
        self.holder.setStyleSheet("QWidget#holder { background: transparent; }")
        self.holder.setAutoFillBackground(False)
        self.column = QVBoxLayout(self.holder)
        self.column.setContentsMargins(0, 0, 6, 12)
        self.column.setSpacing(0)
        self.column.addStretch()
        self.setWidget(self.holder)
        self.items: list[QWidget] = []

    def clear(self) -> None:
        for widget in self.items:
            self.column.removeWidget(widget)
            widget.deleteLater()
        self.items = []

    def add(self, widget: QWidget) -> None:
        self.column.insertWidget(self.column.count() - 1, widget)
        self.items.append(widget)

    def set_widgets(self, widgets, keep_position: bool = False) -> None:
        position = self.verticalScrollBar().value()
        self.setUpdatesEnabled(False)               # one batched relayout, no piecemeal repaint
        self.clear()
        for widget in widgets:
            self.add(widget)
        self.setUpdatesEnabled(True)
        QTimer.singleShot(0, lambda: self.verticalScrollBar().setValue(position if keep_position else 0))


class ScanPage(Page):
    title = "Full 360° Scan"
    subtitle = "Choose a profile, then run Layer 1 to Layer 7 diagnostics with AI root-cause analysis"

    def __init__(self, app, key=""):
        super().__init__(app, key)
        self.card = ProfileCard()
        self.root.addWidget(self.card)
        self.smb, self.rdp = self.card.entries["smb"], self.card.entries["rdp"]

        live = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        row = QHBoxLayout(live)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(16)
        self.ring = ProgressRing(112, 10)
        row.addWidget(self.ring)
        info = QVBoxLayout()
        info.setSpacing(3)
        self.phase = QLabel("Ready to scan")
        self.phase.setFont(t.font(11, bold=True))
        self.status = QLabel("Ready.")
        self.status.setStyleSheet(f"color:{t.MUTED}")
        self.status.setMinimumWidth(10)
        counters = QHBoxLayout()
        counters.setSpacing(8)
        self.elapsed = QLabel("0:00")
        self.elapsed.setFont(t.font(9.5, bold=True))
        self.count = QLabel("0 / 0 checks")
        self.badges: dict[str, Badge] = {}
        counters.addWidget(self.elapsed)
        counters.addWidget(self.count)
        for name, colors in (("PASS", t.PASS), ("WARN", t.WARN), ("FAIL", t.FAIL)):
            self.badges[name] = Badge(f"0 {name.lower()}", colors)
            counters.addWidget(self.badges[name])
        counters.addStretch()
        info.addStretch()
        info.addWidget(self.phase)
        info.addWidget(self.status)
        info.addLayout(counters)
        info.addStretch()
        row.addLayout(info, 1)
        buttons = QVBoxLayout()
        self.run_button = primary(QPushButton("Run Scan"))
        self.run_button.setFixedWidth(130)
        self.run_button.clicked.connect(app.start_scan)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(app.cancel_scan)
        buttons.addStretch()
        buttons.addWidget(self.run_button)
        buttons.addWidget(self.cancel_button)
        buttons.addStretch()
        row.addLayout(buttons)
        self.root.addWidget(live)

        self.tools = QWidget()
        bar = QHBoxLayout(self.tools)
        bar.setContentsMargins(4, 0, 4, 0)
        self.filter_buttons: dict[str, QPushButton] = {}
        for name in FILTERS:
            b = QPushButton(name)
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setStyleSheet(t.segmented_qss(min_height=24, radius=12, padding="0 12px"))
            b.clicked.connect(lambda _=False, n=name: self.set_filter(n))
            bar.addWidget(b)
            self.filter_buttons[name] = b
        bar.addStretch()
        self.fold_button = QPushButton("Collapse sections")
        self.fold_button.clicked.connect(self.toggle_all)
        bar.addWidget(self.fold_button)
        self.export_button = primary(QPushButton("Export"))
        self.export_menu = QMenu(self)
        for label, extension in EXPORTS:
            action = QAction(label, self)
            action.triggered.connect(lambda _=False, e=extension: self.export(e))
            self.export_menu.addAction(action)
        self.export_menu.addSeparator()
        self.anonymize_action = QAction("Anonymize sensitive data", self, checkable=True, checked=True)
        self.export_menu.addAction(self.anonymize_action)
        self.export_button.setMenu(self.export_menu)
        bar.addWidget(self.export_button)
        self.root.addWidget(self.tools)
        self.tools.hide()

        self.list = ResultsList()
        self.root.addWidget(self.list, 1)
        self.filter = "All"
        self.filter_buttons["All"].setChecked(True)
        self.query = ""
        self._expanded: set[str] = set()
        self._closed: set[str] = set()
        self.cards: list[ResultCard] = []
        self.sections: list[SectionLabel] = []
        self.topology_summary: TopologySummaryCard | None = None
        self._started = 0.0
        self._live = {"PASS": 0, "WARN": 0, "FAIL": 0}
        self._ticker = QTimer(self)
        self._ticker.setInterval(500)
        self._ticker.timeout.connect(self._tick)
        self._placeholder("Pick a profile and press Run Scan. Results appear here as expandable cards.")

    def _placeholder(self, text: str) -> None:
        self.cards, self.sections = [], []
        note = QLabel(text)
        note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        note.setStyleSheet(f"color:{t.MUTED}; padding:30px;")
        self.list.set_widgets([note])

    def _refuse(self, message: str):
        self.status.setText(message)
        self.status.setStyleSheet(f"color:{t.FAIL[1]}")
        return None

    def plan(self):
        """What to run, or None (with a message) if the selection or a target is not usable."""
        card = self.card
        for name in ("smb", "rdp"):
            text = card.text(name)
            if text and not is_valid_target(text):
                card.set_expanded(True)
                card.set_targets(True)
                return self._refuse(f"'{text}' is not a valid host name or IP address.")
        if "sweep" in card.selected() and not card.authorized:
            return self._refuse("Tick the authorization box to run the LAN sweep, or untick that module.")
        from core.models import ScanOptions
        try:
            return build_plan(card.selected(), Targets(card.text("sweep"), card.text("tls"), card.text("sites")),
                              ScanOptions(smb_host=card.text("smb"), rdp_host=card.text("rdp")), self.app.engines)
        except ValueError as exc:
            card.set_expanded(True)
            if card.selected():
                card.set_targets(True)
            return self._refuse(str(exc))

    # -- scan lifecycle (GUI thread)
    def scan_started(self) -> None:
        self.run_button.setText("Scanning…")
        self.run_button.setEnabled(False)
        self.cancel_button.setEnabled(True)
        self.card.set_targets(False)
        self.card.set_expanded(False)
        self.tools.hide()
        self.status.setText("Starting…")
        self.status.setStyleSheet(f"color:{t.MUTED}")
        self.phase.setText("Starting…")
        self._placeholder("Running silent, read-only diagnostics…")
        self._live = {"PASS": 0, "WARN": 0, "FAIL": 0}
        self._show_live(0, 0)
        self.ring.reset("in progress")
        self.ring.set_fraction(0.02, "in progress")
        self._started = time.monotonic()
        self._ticker.start()

    def _show_live(self, done: int, total: int) -> None:
        self.count.setText(f"{done} / {total} checks")
        for name, badge in self.badges.items():
            badge.setText(f"{self._live[name]} {name.lower()}")

    def _tick(self) -> None:
        seconds = int(time.monotonic() - self._started)
        self.elapsed.setText(f"{seconds // 60}:{seconds % 60:02d}")

    def scan_progress(self, done, total, label, result=None) -> None:
        if result is not None and result.status.value in self._live:
            self._live[result.status.value] += 1
        layer = getattr(result, "layer", "") or label
        self.phase.setText(layer if len(layer) <= 60 else layer[:59] + "…")
        self.status.setText(label if len(label) <= 90 else label[:89] + "…")
        self._show_live(done, total)
        self.ring.set_fraction(done / max(total, 1), "in progress")

    def scan_finished(self, message: str, failed: bool = False) -> None:
        self._ticker.stop()
        self._tick()
        self.run_button.setText("Run Scan")
        self.run_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self.status.setText(message)
        self.status.setStyleSheet(f"color:{t.FAIL[1] if failed else t.MUTED}")
        if self.app.report:
            self.tools.show()
        if failed:
            self.phase.setText("Scan failed")
            self.ring.set_fraction(0.0, "failed")
            self._placeholder("The scan did not complete.")
        else:
            self.phase.setText("Scan cancelled" if self.app.report and self.app.report.cancelled else "Scan complete")
            self.ring.set_fraction(1.0, "complete")

    def note(self, message: str, failed: bool = False) -> None:
        """Appends the outcome of an automatic action to the status line."""
        self.status.setText(f"{self.status.text()}  \u00b7  {message}")
        if failed:
            self.status.setStyleSheet(f"color:{t.FAIL[1]}")

    # -- results
    def on_report(self) -> None:
        self._expanded = {r.check_id for r in self.app.report.results if r.status.value == "FAIL"}
        self._closed = set()
        self.tools.show()
        self._render()

    def set_filter(self, name: str) -> None:
        self.filter = name
        for key, b in self.filter_buttons.items():
            b.setChecked(key == name)
        self._render()

    def apply_filter(self, text: str) -> None:
        self.query = text.lower()
        if self.app.report:
            self._render()

    def toggle_all(self) -> None:
        layers = {r.layer for r in self.app.report.results} if self.app.report else set()
        self._closed = set() if layers <= self._closed else layers
        self._render()

    def toggle_section(self, layer: str) -> None:
        self._closed.symmetric_difference_update({layer})
        self._render(keep_position=True)

    def _render(self, keep_position: bool = False) -> None:
        report = self.app.report
        if not report:
            return
        for card in self.cards:                 # remember what the engineer opened
            (self._expanded.add if card.expanded else self._expanded.discard)(card.result.check_id)
        wanted = FILTERS[self.filter]
        shown = [r for r in report.results if not wanted or r.status.value in wanted]
        if self.query:
            shown = [r for r in shown if self.query in " ".join(
                (r.check_id, r.title, r.status.value, r.layer, r.summary)).lower()]
        widgets: list[QWidget] = [Banner(self.app.analysis, partial=report.cancelled)]
        self.topology_summary = TopologySummaryCard(self.app)
        self.topology_summary.update_from_report(report)
        widgets.append(self.topology_summary)
        self.cards, self.sections = [], []
        layers: dict[str, list] = {}
        for result in shown:
            layers.setdefault(result.layer, []).append(result)
        for layer, results in layers.items():
            closed = layer in self._closed
            section = SectionButton(layer, section_note(results), closed)
            section.clicked.connect(lambda _=False, name=layer: self.toggle_section(name))
            widgets.append(section)
            self.sections.append(section)
            if closed:
                continue
            for result in results:
                card = ResultCard(result, result.check_id in self._expanded)
                widgets.append(card)
                self.cards.append(card)
        if not shown:
            empty = QLabel("No results in this filter.")
            empty.setStyleSheet(f"color:{t.MUTED}; padding:24px;")
            widgets.append(empty)
        everything = {r.layer for r in report.results}
        self.fold_button.setText("Expand sections" if everything <= self._closed else "Collapse sections")
        self.list.set_widgets(widgets, keep_position)

    # -- quick export
    def export(self, extension: str) -> None:
        if not self.app.report:
            return
        filters = {"pdf": "PDF (*.pdf)", "html": "HTML (*.html)", "txt": "Text (*.txt)"}
        path, _ = QFileDialog.getSaveFileName(self, "Save report", export_core.default_filename(extension),
                                              filters[extension])
        if not path:
            return
        try:
            saved = export_core.save_report(path, self.app.report, self.app.analysis,
                                            anonymize=self.anonymize_action.isChecked())
            self.status.setText(f"Saved {saved}")
            self.status.setStyleSheet(f"color:{t.PASS[1]}")
        except Exception as exc:         # show it instead of failing silently
            self.status.setText(f"Export failed: {exc}")
            self.status.setStyleSheet(f"color:{t.FAIL[1]}")


class SectionButton(QPushButton):
    def __init__(self, layer: str, note: str, closed: bool, parent=None):
        super().__init__(f"{'▸' if closed else '▾'}  {layer.upper()}   ·   {note}", parent)
        self.setFlat(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet(f"QPushButton {{ border:none; background:transparent; color:{t.MUTED}; text-align:left; "
                           f"font-size:8pt; font-weight:700; padding:10px 4px 2px 4px; min-height:20px; }}"
                           f"QPushButton:hover {{ color:{t.TEXT}; }}")
