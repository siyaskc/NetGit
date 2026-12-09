"""Wireshark / TShark page: timed capture explained in plain English."""
from __future__ import annotations

import shutil
import threading
import time

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout)

from engine import wireshark_tool as ws
from engine.external import open_unelevated

from . import theme as t
from .glass import GlassCard
from .page_base import Page
from .results import ResultCard, SectionLabel, wrap_label
from .scan_page import ResultsList
from .widgets import primary, set_clipboard, thin_bar


class WiresharkPage(Page):
    title = "Wireshark / TShark"
    subtitle = "Timed packet capture on this PC, explained in plain English"

    def __init__(self, app, key="", finder=ws.find_tools, lister=ws.list_interfaces):
        super().__init__(app, key)
        self.finder, self.lister = finder, lister
        self.tools: ws.Tools | None = None
        self.interfaces: dict[str, str] = {}          # menu label -> device
        self.job: ws.Capture | None = None
        self.capture_path = None
        self.cards: list[ResultCard] = []
        self._listing = False
        self._started = 0.0

        self.guide = GlassCard(radius=t.RADIUS, pad=12, fill_top=t.WARN[0], fill_bottom=t.WARN[0], elevation=6)
        g = QVBoxLayout(self.guide)
        g.setContentsMargins(0, 0, 0, 0)
        head = QLabel("Wireshark (tshark) was not found on this PC")
        head.setFont(t.font(11, bold=True))
        head.setStyleSheet(f"color:{t.WARN[1]}")
        g.addWidget(head)
        g.addWidget(wrap_label("Download the installer, keep TShark and Npcap selected, install under Program Files, "
                               "then click Re-detect.", 9.5, t.WARN[1]))
        row = QHBoxLayout()
        download = primary(QPushButton("Open Download Page"))
        download.clicked.connect(lambda: open_unelevated(ws.DOWNLOAD_URL))
        copy = QPushButton("Copy Install Command")
        copy.clicked.connect(lambda: self._clipboard(ws.INSTALL_COMMAND))
        redetect = QPushButton("Re-detect")
        redetect.clicked.connect(self.detect)
        for b in (download, copy, redetect):
            row.addWidget(b)
        row.addStretch()
        g.addLayout(row)
        self.root.addWidget(self.guide)

        form = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        f = QVBoxLayout(form)
        f.setContentsMargins(0, 0, 0, 0)
        top = QHBoxLayout()
        self.interface = QComboBox()
        self.interface.addItem("No interfaces yet")
        self.interface.setMinimumWidth(200)
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.load_interfaces)
        self.filter = QComboBox()
        self.filter.addItems([x.label for x in ws.FILTERS.values()])
        self.filter.currentIndexChanged.connect(lambda _: self._describe())
        self.duration = QComboBox()
        self.duration.addItems([f"{s} s" for s in ws.DURATIONS])
        self.start_button = primary(QPushButton("Start Capture"))
        self.start_button.clicked.connect(self.toggle)
        top.addWidget(self.interface, 1)
        for w in (refresh, self.filter, self.duration, self.start_button):
            top.addWidget(w)
        f.addLayout(top)
        self.authorized = QCheckBox("I am authorized to capture traffic on this network")
        self.authorized.setCursor(Qt.CursorShape.PointingHandCursor)
        f.addWidget(self.authorized)
        self.description = wrap_label("", 9, t.MUTED)
        f.addWidget(self.description)
        self.progress = thin_bar()
        f.addWidget(self.progress)
        self.status = wrap_label("Ready.", 9, t.MUTED)
        f.addWidget(self.status)
        self.root.addWidget(form)

        actions = QHBoxLayout()
        self.open_button = QPushButton("Open in Wireshark")
        self.open_button.clicked.connect(self.open_capture)
        self.save_button = QPushButton("Save .pcap As…")
        self.save_button.clicked.connect(self.save_capture)
        self.delete_button = QPushButton("Delete Capture")
        self.delete_button.clicked.connect(self.delete_capture)
        for b in (self.open_button, self.save_button, self.delete_button):
            actions.addWidget(b)
        actions.addStretch()
        note = QLabel("Captures can contain sensitive data.")
        note.setStyleSheet(f"color:{t.MUTED}")
        actions.addWidget(note)
        self.root.addLayout(actions)
        self.list = ResultsList()
        self.root.addWidget(self.list, 1)
        self._ticker = QTimer(self)
        self._ticker.setInterval(200)
        self._ticker.timeout.connect(self._tick)
        self._describe()
        self._show([], "Choose an interface and filter, then start a capture.")
        self.detect()
        self._enable_file_buttons()

    # -- helpers
    def selected_filter(self) -> ws.Filter:
        return next(x for x in ws.FILTERS.values() if x.label == self.filter.currentText())

    def _describe(self) -> None:
        self.description.setText(self.selected_filter().hint)

    def _say(self, text: str, color: str = t.MUTED) -> None:
        self.status.setText(text)
        self.status.setStyleSheet(f"color:{color}; border:none; background:transparent;")

    def _clipboard(self, text: str) -> None:
        set_clipboard(text)
        self._say("Copied to the clipboard.", t.PASS[1])

    def _enable_file_buttons(self) -> None:
        exists = bool(self.capture_path and self.capture_path.is_file() and not self.job)
        self.open_button.setEnabled(bool(exists and self.tools and self.tools.gui))
        self.save_button.setEnabled(exists)
        self.delete_button.setEnabled(exists)

    def _ready(self) -> None:
        self.start_button.setEnabled(bool(self.tools and self.interfaces))

    def _show(self, insights, notice: str = "") -> None:
        self.cards = [ResultCard(i, i.status.value in ("FAIL", "WARN"), "Copy Filter",
                                 "Wireshark display filter  ·  paste it into Wireshark's filter bar",
                                 "From this capture only") for i in insights]
        if insights:
            self.list.set_widgets([SectionLabel("Findings"), *self.cards])
        else:
            label = QLabel(notice)
            label.setWordWrap(True)
            label.setStyleSheet(f"color:{t.MUTED}; padding:28px;")
            self.list.set_widgets([label])

    # -- detection
    def detect(self) -> None:
        self.tools = self.finder()
        self.interfaces = {}
        self._listing = False               # a listing for the previous tools is now irrelevant
        self.guide.setVisible(not self.tools)
        if self.tools:
            self._say(f"TShark found: {self.tools.tshark}")
        else:
            self._say("Install Wireshark to enable capture.", t.WARN[1])
        self._ready()

    def on_show(self) -> None:
        if not self.job and not self.tools:
            self.detect()
        if self.tools and not self.interfaces:
            self.load_interfaces()

    def load_interfaces(self) -> None:
        if not self.tools or self._listing or self.job:
            return
        self._listing = True
        self._say("Listing capture interfaces…")
        tools = self.tools

        def work():                          # tshark -D can take several seconds
            try:
                self.app.post("capture", tools, "interfaces", self.lister(tools))
            except RuntimeError as exc:
                self.app.post("capture", tools, "interface_error", str(exc))
        threading.Thread(target=work, daemon=True).start()

    # -- capture
    def toggle(self) -> None:
        if self.job:
            self.job.cancel()
            self._say("Stopping…")
        else:
            self.start()

    def start(self) -> None:
        if not self.tools or self.interface.currentText() not in self.interfaces:
            return
        if not self.authorized.isChecked():
            self._say("Confirm that you are authorized to capture on this network.", t.FAIL[1])
            return
        chosen = self.selected_filter()
        seconds = int(self.duration.currentText().split()[0])
        try:
            path = ws.new_capture_path(chosen.key)
            job = ws.Capture(self.tools, self.interfaces[self.interface.currentText()], chosen, seconds, path)
        except (OSError, ValueError) as exc:
            self._say(str(exc), t.FAIL[1])
            return
        self.job, self.capture_path = job, None
        self._enable_file_buttons()
        self._show([], f"Capturing for {seconds} seconds. {chosen.hint}")
        self.start_button.setText("Stop")
        self._started = time.monotonic()
        self._ticker.start()
        tools = self.tools

        def work():
            try:
                error = job.run()
                if job.cancelled:
                    self.app.post("capture", job, "cancelled", None)
                elif error:
                    self.app.post("capture", job, "error", error)
                else:
                    self.app.post("capture", job, "analysing", None)
                    insights = ws.analyze_packets(ws.decode(tools, job.path), chosen.key)
                    self.app.post("capture", job, "done", insights)
            except Exception as exc:         # report it rather than leaving the page stuck
                self.app.post("capture", job, "error", str(exc))
        threading.Thread(target=work, daemon=True).start()

    def _tick(self) -> None:
        job = self.job
        if job is None:
            self._ticker.stop()
            return
        elapsed = time.monotonic() - self._started
        if elapsed < job.seconds:
            self.progress.setValue(int(1000 * elapsed / job.seconds))
            self._say(f"Capturing… {job.seconds - elapsed:.0f} s left")
        else:
            self._ticker.stop()

    def deliver(self, job, kind, value) -> None:
        if kind in ("interfaces", "interface_error") and job is not self.tools:
            return
        if kind == "interfaces":
            self._listing = False
            self.interfaces = {}
            for item in value:
                label = item.name if item.name not in self.interfaces else f"{item.name} ({item.device[-8:]})"
                self.interfaces[label] = item.device
            names = list(self.interfaces)
            self.interface.clear()
            self.interface.addItems(names)
            active = self.app.adapter
            self.interface.setCurrentText(active if active in self.interfaces else names[0])
            self._say(f"{len(names)} interface(s) available.")
            self._ready()
        elif kind == "interface_error":
            self._listing = False
            self._say(value, t.FAIL[1])
        elif job is not self.job:
            return
        elif kind == "analysing":
            self.progress.setValue(1000)
            self._say("Analysing packets…")
        else:
            self.job = None
            self._ticker.stop()
            self.start_button.setText("Start Capture")
            if job.path.is_file():
                self.capture_path = job.path
            if kind == "done":
                self.progress.setValue(1000)
                self._show(value)
                self._say(ws.headline(value), t.TEXT_2)
            elif kind == "cancelled":
                self.progress.setValue(0)
                self._discard(job.path)
                self._show([], "Capture stopped and discarded.")
                self._say("Capture stopped.", t.WARN[1])
            else:
                self.progress.setValue(0)
                self._show([], "No findings: the capture did not complete.")
                self._say(value, t.FAIL[1])
            self._enable_file_buttons()

    # -- capture file
    def open_capture(self) -> None:
        if self.capture_path and self.capture_path.is_file():
            open_unelevated(str(self.capture_path))
            self._say("Opening the capture… If nothing appears, use Save As and open it from Wireshark.")

    def save_capture(self, target: str = "") -> None:
        if not (self.capture_path and self.capture_path.is_file()):
            return
        if not target:
            target, _ = QFileDialog.getSaveFileName(self, "Save capture", self.capture_path.name, "PCAP (*.pcap)")
        if not target:
            return
        try:
            shutil.copyfile(self.capture_path, target)
        except OSError as exc:
            self._say(f"Could not save: {exc}", t.FAIL[1])
            return
        self._say(f"Saved to {target}", t.PASS[1])

    def _discard(self, path) -> bool:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            self._say(f"Could not delete {path}: {exc}", t.FAIL[1])
            return False
        if self.capture_path == path:
            self.capture_path = None
        return True

    def delete_capture(self) -> None:
        if self.capture_path and self._discard(self.capture_path):
            self._say("Capture deleted.", t.PASS[1])
        self._enable_file_buttons()

    def shutdown(self) -> None:
        if self.job:
            self.job.cancel()
