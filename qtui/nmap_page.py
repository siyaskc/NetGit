"""Nmap Scanner page."""
from __future__ import annotations

import threading
import time

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
                               QMessageBox, QPlainTextEdit, QPushButton, QTreeWidget, QTreeWidgetItem, QVBoxLayout)

from engine import nmap_tool as nmap
from engine.external import open_unelevated

from . import theme as t
from .export_page import preview_box
from .glass import GlassCard
from .page_base import Page
from .results import wrap_label
from .widgets import primary, set_clipboard, thin_bar

TREE_QSS = (f"QTreeWidget {{ background:#FFFFFF; color:{t.TEXT}; border:1px solid {t.BORDER_STRONG}; border-radius:12px; "
            f"alternate-background-color:{t.BG}; }} QTreeWidget::item {{ min-height:26px; padding:2px 4px; }} "
            f"QTreeWidget::item:selected {{ background:{t.ACCENT_SOFT}; color:{t.ACCENT_HOVER}; }} "
            f"QHeaderView::section {{ background:{t.SUBTLE}; color:{t.TEXT_2}; border:none; padding:6px 8px; "
            f"font-weight:600; }}")


class NmapPage(Page):
    title = "Nmap Scanner"
    subtitle = "Host discovery, service versions and vulnerability checks with your installed Nmap"

    def __init__(self, app, key="", finder=nmap.find_nmap):
        super().__init__(app, key)
        self.finder = finder
        self.nmap_path: str | None = None
        self.job: nmap.NmapScan | None = None
        self.hosts: list = []
        self.details: dict[int, str] = {}
        self._started = 0.0
        self.confirm = lambda title, text: QMessageBox.question(self, title, text) == QMessageBox.StandardButton.Yes

        # shown only when Nmap is missing
        self.guide = GlassCard(radius=t.RADIUS, pad=12, fill_top=t.WARN[0], fill_bottom=t.WARN[0], elevation=6)
        g = QVBoxLayout(self.guide)
        g.setContentsMargins(0, 0, 0, 0)
        head = QLabel("Nmap is not installed on this PC")
        head.setFont(t.font(11, bold=True))
        head.setStyleSheet(f"color:{t.WARN[1]}")
        g.addWidget(head)
        g.addWidget(wrap_label("Download the installer (keep Npcap selected), install under Program Files, then "
                               "click Re-detect.", 9.5, t.WARN[1]))
        row = QHBoxLayout()
        download = primary(QPushButton("Open Download Page"))
        download.clicked.connect(lambda: open_unelevated(nmap.DOWNLOAD_URL))
        copy = QPushButton("Copy Install Command")
        copy.clicked.connect(lambda: self._clipboard(nmap.INSTALL_COMMAND))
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
        self.target = QLineEdit()
        self.target.setPlaceholderText("Target: 192.168.1.0/24, 192.168.1.10 or 10.0.0.1-50")
        subnet = QPushButton("Use my subnet")
        subnet.clicked.connect(self.use_subnet)
        self.profile = QComboBox()
        self.profile.addItems([p.label for p in nmap.PROFILES.values()])
        self.profile.currentIndexChanged.connect(lambda _: self._describe())
        self.start_button = primary(QPushButton("Start Scan"))
        self.start_button.clicked.connect(self.toggle)
        top.addWidget(self.target, 1)
        for w in (subnet, self.profile, self.start_button):
            top.addWidget(w)
        f.addLayout(top)
        mid = QHBoxLayout()
        self.authorized = QCheckBox("I am authorized to scan these targets")
        self.authorized.setCursor(Qt.CursorShape.PointingHandCursor)
        mid.addWidget(self.authorized)
        self.description = wrap_label("", 9, t.MUTED)
        mid.addWidget(self.description, 1)
        f.addLayout(mid)
        self.progress = thin_bar()
        f.addWidget(self.progress)
        self.status = wrap_label("Ready.", 9, t.MUTED)
        f.addWidget(self.status)
        self.root.addWidget(form)

        self.results = GlassCard(radius=t.RADIUS, pad=10, elevation=6)
        r = QVBoxLayout(self.results)
        r.setContentsMargins(0, 0, 0, 0)
        self.table = QTreeWidget()
        self.table.setHeaderLabels(["Host / Port", "State", "Service", "Version / Details"])
        self.table.setAlternatingRowColors(True)
        self.table.setStyleSheet(TREE_QSS)
        self.table.setRootIsDecorated(True)
        header = self.table.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 240)
        self.table.setColumnWidth(1, 80)
        self.table.setColumnWidth(2, 130)
        self.table.itemSelectionChanged.connect(self._selected)
        r.addWidget(self.table, 3)
        self.detail = preview_box()
        self.detail.setFixedHeight(90)
        self.detail.setPlainText("Select a row to see script output and details.")
        r.addWidget(self.detail)
        actions = QHBoxLayout()
        actions.addStretch()
        self.anonymize = QCheckBox("Anonymize exports")
        self.anonymize.setCursor(Qt.CursorShape.PointingHandCursor)
        self.anonymize.setChecked(True)
        self.copy_button = QPushButton("Copy Table (CSV)")
        self.copy_button.clicked.connect(self.copy_csv)
        self.save_button = QPushButton("Save CSV…")
        self.save_button.clicked.connect(self.save_csv)
        for w in (self.anonymize, self.copy_button, self.save_button):
            actions.addWidget(w)
        r.addLayout(actions)
        self.root.addWidget(self.results, 1)
        self._describe()
        self.detect()
        self._enable_export()

    # -- helpers
    def selected_profile(self) -> nmap.Profile:
        return next(p for p in nmap.PROFILES.values() if p.label == self.profile.currentText())

    def _describe(self) -> None:
        profile = self.selected_profile()
        self.description.setText(profile.description)
        self.description.setStyleSheet(
            f"color:{t.WARN[1] if profile.intrusive else t.MUTED}; border:none; background:transparent;")

    def _say(self, text: str, color: str = t.MUTED) -> None:
        self.status.setText(text)
        self.status.setStyleSheet(f"color:{color}; border:none; background:transparent;")

    def _clipboard(self, text: str) -> None:
        set_clipboard(text)
        self._say("Copied to the clipboard.", t.PASS[1])

    def _enable_export(self) -> None:
        self.copy_button.setEnabled(bool(self.hosts))
        self.save_button.setEnabled(bool(self.hosts))

    def _show_results(self) -> None:
        """Without Nmap and without earlier results, an empty table only crowds out the install guide."""
        self.results.setVisible(bool(self.nmap_path or self.hosts))

    def detect(self) -> None:
        self.nmap_path = self.finder()
        self.guide.setVisible(not self.nmap_path)
        if self.nmap_path:
            self._say(f"Nmap found: {self.nmap_path}")
        else:
            self._say("Install Nmap to enable scanning.", t.WARN[1])
        self.start_button.setEnabled(bool(self.nmap_path))
        self._show_results()

    def on_show(self) -> None:
        if not self.job and not self.nmap_path:
            self.detect()
        if not self.target.text() and self.app.subnet:
            self.use_subnet()

    def use_subnet(self) -> None:
        if not self.app.subnet:
            self._say("The local subnet is not known yet.", t.WARN[1])
            return
        self.target.setText(self.app.subnet)

    # -- scanning
    def toggle(self) -> None:
        if self.job:
            self.job.cancel()
            self._say("Stopping…")
        else:
            self.start()

    def start(self) -> None:
        if not self.nmap_path:
            return
        try:
            targets = nmap.parse_targets(self.target.text())
        except ValueError as exc:
            self._say(str(exc), t.FAIL[1])
            return
        if not self.authorized.isChecked():
            self._say("Confirm that you are authorized to scan these targets.", t.FAIL[1])
            return
        profile = self.selected_profile()
        warnings = []
        if profile.intrusive:
            warnings.append(profile.description)
        if nmap.has_public_target(targets):
            warnings.append("A target is a host name or a public address, possibly outside your network.")
        if warnings and not self.confirm("Confirm scan", "\n\n".join(warnings) + "\n\nContinue?"):
            return
        self._clear()
        job = self.job = nmap.NmapScan(self.nmap_path, profile, targets)
        self._started = time.monotonic()
        self.start_button.setText("Stop")
        self.progress.setValue(0)
        self._say("Starting Nmap…")

        def work():
            outcome = job.run(lambda task, pct: self.app.post("nmap", job, "progress", (task, pct)))
            self.app.post("nmap", job, "done", outcome)
        threading.Thread(target=work, daemon=True).start()

    def deliver(self, job, kind, value) -> None:
        if job is not self.job:
            return
        if kind == "progress":
            task, percent = value
            self.progress.setValue(int(percent * 10))
            self._say(f"{task}: {percent:.0f}%  ·  {time.monotonic() - self._started:.0f} s elapsed")
            return
        self.job = None
        self.start_button.setText("Start Scan")
        self.show_outcome(value)

    def _clear(self) -> None:
        self.hosts, self.details = [], {}
        self.table.clear()
        self.detail.setPlainText("Select a row to see script output and details.")
        self._enable_export()

    def _add(self, parent, cells, text: str, bad: bool, host: bool = False) -> QTreeWidgetItem:
        item = QTreeWidgetItem(cells)
        (parent.addChild if isinstance(parent, QTreeWidgetItem) else self.table.addTopLevelItem)(item)
        if bad:
            from PySide6.QtGui import QBrush, QColor
            for column in range(4):
                item.setBackground(column, QBrush(QColor(t.FAIL[0])))
                item.setForeground(column, QBrush(QColor(t.FAIL[1])))
        self.details[id(item)] = text
        item.setData(0, Qt.ItemDataRole.UserRole, id(item))
        return item

    def show_outcome(self, outcome) -> None:
        self._clear()
        self.hosts = outcome.hosts
        for host in outcome.hosts:
            name = f"{host.address}  {host.hostname}".strip()
            extra = " · ".join(v for v in (host.os_guess, host.vendor, host.mac) if v)
            row = self._add(None, [name, host.state, "", extra], self._detail_text(f"{name}\n{extra}", host.scripts),
                            host.vulnerable, True)
            for port in host.ports:
                self._add(row, [f"{port.number}/{port.protocol}", port.state, port.service, port.version],
                          self._detail_text(f"{host.address} {port.number}/{port.protocol} {port.service} "
                                            f"{port.version}", port.scripts), port.vulnerable)
            row.setExpanded(True)
        self._enable_export()
        self._show_results()
        if outcome.cancelled:
            self._say("Scan stopped.", t.WARN[1])
        elif outcome.error:
            self._say(outcome.error, t.FAIL[1])
        else:
            self.progress.setValue(1000)
            note = "" if outcome.hosts else " No live hosts answered."
            self._say(f"{nmap.summarize(outcome.hosts)}{note}  ({outcome.duration_s} s)  ·  {outcome.command}",
                      t.TEXT_2)
        if outcome.warnings:
            self.detail.setPlainText("Nmap messages:\n" + outcome.warnings)

    @staticmethod
    def _detail_text(head: str, scripts) -> str:
        body = "\n\n".join(f"[{name}]\n{output}" for name, output in scripts)
        return f"{head.strip()}\n\n{body}".strip()

    def _selected(self) -> None:
        chosen = self.table.selectedItems()
        if chosen:
            self.detail.setPlainText(self.details.get(chosen[0].data(0, Qt.ItemDataRole.UserRole), ""))

    def copy_csv(self) -> None:
        self._clipboard(nmap.to_csv(self.hosts, self.anonymize.isChecked()))

    def save_csv(self, path: str = "") -> None:
        if not path:
            path, _ = QFileDialog.getSaveFileName(self, "Save CSV", "netgit-nmap.csv", "CSV (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8-sig", newline="") as handle:
                handle.write(nmap.to_csv(self.hosts, self.anonymize.isChecked()))
        except OSError as exc:
            self._say(f"Could not save: {exc}", t.FAIL[1])
            return
        self._say(f"Saved to {path}", t.PASS[1])

    def shutdown(self) -> None:
        if self.job:
            self.job.cancel()
