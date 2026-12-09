"""Watch Mode: continuous ping / jitter monitor."""
from __future__ import annotations

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QGuiApplication, QPainter
from PySide6.QtWidgets import (QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit, QPushButton,
                               QScrollArea, QVBoxLayout, QWidget, QFrame)

from core.watch import WatchMonitor

from . import theme as t
from .export_page import preview_box
from .glass import GlassCard
from .page_base import Page
from .results import wrap_label
from .widgets import Badge, primary

INTERVALS = {"1 s": 1.0, "2 s": 2.0, "5 s": 5.0}
STATS = [("sent", "Sent"), ("loss", "Loss"), ("avg", "Average"), ("jitter", "Jitter"),
         ("range", "Min / Max"), ("drops", "Drops")]


class Sparkline(QWidget):
    """Last 120 samples as bars; lost samples are red. Painted by Qt, so a restore never leaves it blank."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.history: list = []
        self.setFixedHeight(48)

    def set_history(self, history) -> None:
        self.history = list(history)
        self.update()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        w, h = self.width(), self.height()
        if self.history and w > 20:
            peak = max([v for v in self.history if v is not None] + [20])
            slot = w / 120
            p.setPen(Qt.PenStyle.NoPen)
            for index, value in enumerate(self.history):
                x = index * slot
                if value is None:
                    p.fillRect(QRectF(x, 0, max(slot - 1, 1), h), QColor("#F87171"))
                else:
                    bar = max(3, value / peak * (h - 6))
                    p.fillRect(QRectF(x, h - bar, max(slot - 1, 1), bar), QColor(t.ACCENT))
        p.end()


class TargetPanel(GlassCard):
    def __init__(self, target: str, parent=None):
        super().__init__(parent, radius=t.RADIUS, pad=12, elevation=6)
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        name = QLabel(target)
        name.setFont(t.font(11.5, bold=True))
        grid.addWidget(name, 0, 0, 1, 4)
        self.badge = Badge("WAITING", t.SKIP)
        grid.addWidget(self.badge, 0, len(STATS) - 1, Qt.AlignmentFlag.AlignRight)
        self.values: dict[str, QLabel] = {}
        for column, (key, label) in enumerate(STATS):
            cap = QLabel(label)
            cap.setStyleSheet(f"color:{t.MUTED}")
            value = QLabel("–")
            value.setFont(t.font(11, bold=True))
            grid.addWidget(cap, 1, column)
            grid.addWidget(value, 2, column)
            self.values[key] = value
        self.spark = Sparkline()
        grid.addWidget(self.spark, 3, 0, 1, len(STATS))

    def update_stats(self, data: dict) -> None:
        def ms(value):
            return "–" if value is None else f"{value} ms"
        latency = data["latency"]
        if latency is None:
            self.badge.set("LOST", t.FAIL)
        else:
            self.badge.set(f"{latency} ms", t.WARN if latency > 100 else t.PASS)
        text = {"sent": str(data["sent"]), "loss": f"{data['loss']}%", "avg": ms(data["avg"]),
                "jitter": ms(data["jitter"]),
                "range": "–" if data["min"] is None else f"{data['min']} / {data['max']} ms",
                "drops": str(data["drops"])}
        for key, label in self.values.items():
            label.setText(text[key])
        self.spark.set_history(data["recent"])


class WatchPage(Page):
    title = "Watch Mode"
    subtitle = "Continuous ping and jitter monitor to catch intermittent drops"

    def __init__(self, app, key=""):
        super().__init__(app, key)
        panel = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        col = QVBoxLayout(panel)
        col.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        self.targets = QLineEdit()
        self.targets.setPlaceholderText("Targets, comma separated (e.g. 192.168.1.1, 8.8.8.8)")
        self.interval = QComboBox()
        self.interval.addItems(list(INTERVALS))
        self.start_button = primary(QPushButton("Start Watching"))
        self.start_button.clicked.connect(self.toggle)
        copy = QPushButton("Copy Log")
        copy.clicked.connect(self.copy_log)
        for widget, stretch in ((self.targets, 1), (self.interval, 0), (self.start_button, 0), (copy, 0)):
            row.addWidget(widget, stretch)
        col.addLayout(row)
        self.verdict = wrap_label("Not running.", 9.5, t.TEXT_2)
        col.addWidget(self.verdict)
        self.root.addWidget(panel)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        scroll.viewport().setAutoFillBackground(False)
        holder = QWidget()
        holder.setObjectName("holder")
        holder.setStyleSheet("QWidget#holder { background: transparent; }")
        self.column = QVBoxLayout(holder)
        self.column.setContentsMargins(0, 0, 6, 10)
        self.panels_layout = QVBoxLayout()
        self.column.addLayout(self.panels_layout)
        self.idle = QLabel("Press Start Watching to see live latency, loss and jitter for each target.")
        self.idle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.idle.setStyleSheet(f"color:{t.MUTED}; padding:28px;")
        self.panels_layout.addWidget(self.idle)
        self.column.addWidget(QLabel("Drop and recovery log"))
        self.log = preview_box()
        self.log.setFixedHeight(150)
        self.log.setPlainText("No drops recorded.")
        self.column.addWidget(self.log)
        self.column.addStretch()
        scroll.setWidget(holder)
        self.root.addWidget(scroll, 1)
        self.log_lines: list[str] = []
        self.monitor: WatchMonitor | None = None
        self.panels: dict[str, TargetPanel] = {}

    def on_show(self) -> None:
        if not self.targets.text().strip() and self.app.info_ready:
            self.targets.setText(", ".join(x for x in (self.app.gateway, "8.8.8.8", "1.1.1.1") if x))

    def toggle(self) -> None:
        self.stop() if self.monitor else self.start()

    def _clear_panels(self) -> None:
        while self.panels_layout.count():
            item = self.panels_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self.panels = {}

    def start(self) -> None:
        names = [v.strip() for v in self.targets.text().split(",") if v.strip()]
        if len(names) > 6:
            self._say("Use at most 6 targets.", t.FAIL[1])
            return
        try:
            monitor = WatchMonitor(names, runner=self.app.runner, interval=INTERVALS[self.interval.currentText()])
        except ValueError as exc:
            self._say(str(exc), t.FAIL[1])
            return
        gateway = self.app.gateway

        def on_sample(sample, stats):          # monitor thread: copy data, never touch widgets
            self.app.post("watch", monitor, {
                "target": sample.target, "latency": sample.latency_ms, "sent": stats.sent,
                "loss": stats.loss_pct, "avg": stats.avg_ms, "jitter": stats.jitter_ms,
                "min": stats.min_ms, "max": stats.max_ms, "drops": stats.drops,
                "recent": list(stats.recent), "events": list(monitor.events),
                "verdict": monitor.verdict(gateway)})

        monitor.on_sample = on_sample
        self.monitor = monitor
        self._clear_panels()
        for name in monitor.stats:
            self.panels[name] = TargetPanel(name)
            self.panels_layout.addWidget(self.panels[name])
        self.log_lines = []
        self.log.setPlainText("No drops recorded.")
        self._say("Watching…", t.TEXT_2)
        self.start_button.setText("Stop Watching")
        self.targets.setEnabled(False)
        monitor.start()

    def _say(self, text: str, color: str = t.TEXT_2) -> None:
        self.verdict.setText(text)
        self.verdict.setStyleSheet(f"color:{color}; border:none; background:transparent;")

    def stop(self) -> None:
        if not self.monitor:
            return
        self.monitor.stop()
        self.monitor = None
        self.start_button.setText("Start Watching")
        self.targets.setEnabled(True)
        for panel in self.panels.values():
            panel.badge.set("STOPPED", t.SKIP)

    def shutdown(self) -> None:
        self.stop()

    def sample(self, monitor, data) -> None:
        if monitor is not self.monitor:
            return                              # late sample from a stopped run
        self.panels[data["target"]].update_stats(data)
        self._say(data["verdict"])
        if data["events"] != self.log_lines:
            self.log_lines = data["events"]
            self.log.setPlainText("\n".join(self.log_lines))
            self.log.verticalScrollBar().setValue(self.log.verticalScrollBar().maximum())

    def copy_log(self) -> None:
        QGuiApplication.clipboard().setText("\n".join(self.log_lines) or "No drops recorded.")
