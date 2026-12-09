"""Export & Reports: anonymized by default, preview, PDF / HTML / TXT / JSON."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QFileDialog, QHBoxLayout, QPlainTextEdit, QPushButton, QVBoxLayout, QLabel

from core.export import build_payload, default_filename, render_text, save_report
from engine.external import open_unelevated

from . import theme as t
from .glass import GlassCard
from .page_base import Page
from .results import wrap_label
from .widgets import primary

HINT = ("Applies to every format; JSON is for Compare PCs. Redaction is best-effort: "
        "read the report before sharing.")
FILTERS = {"pdf": "PDF (*.pdf)", "html": "HTML (*.html)", "txt": "Text (*.txt)", "json": "JSON (*.json)"}


def preview_box() -> QPlainTextEdit:
    box = QPlainTextEdit()
    box.setReadOnly(True)
    box.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
    box.setFont(t.font(9.5, mono=True))
    box.setStyleSheet(f"QPlainTextEdit {{ background:#F7FAFE; color:{t.TEXT}; border:1px solid {t.BORDER_STRONG}; "
                      f"border-top:1.4px solid #BACAE0; border-radius:12px; padding:8px; "
                      f"selection-background-color:{t.ACCENT}; selection-color:white; }}")
    return box


class ExportPage(Page):
    title = "Export & Reports"
    subtitle = "Executive PDF and HTML reports, privacy-safe by default"

    def __init__(self, app, key=""):
        super().__init__(app, key)
        panel = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        col = QVBoxLayout(panel)
        col.setContentsMargins(0, 0, 0, 0)
        self.anonymize = QCheckBox("Anonymize sensitive data (host, user, domain, Wi-Fi name, IPs, MACs)")
        self.anonymize.setCursor(Qt.CursorShape.PointingHandCursor)
        self.anonymize.setChecked(True)
        self.anonymize.toggled.connect(lambda _: self.refresh())
        col.addWidget(self.anonymize)
        row = QHBoxLayout()
        self.pdf_button = primary(QPushButton("Export PDF Report"))
        self.html_button = primary(QPushButton("Export HTML Report"))
        self.txt_button = QPushButton("Export TXT")
        self.json_button = QPushButton("JSON")
        self.copy_button = QPushButton("Copy Text")
        self.save_buttons = (self.pdf_button, self.html_button, self.txt_button, self.json_button)
        for button, ext in zip(self.save_buttons, ("pdf", "html", "txt", "json")):
            button.clicked.connect(lambda _=False, e=ext: self.save(e))
        self.copy_button.clicked.connect(self.copy)
        for button in (*self.save_buttons, self.copy_button):
            row.addWidget(button)
        row.addStretch()
        col.addLayout(row)
        foot = QHBoxLayout()
        self.message = wrap_label(HINT, 9.5, t.MUTED)
        foot.addWidget(self.message, 1)
        self.open_button = QPushButton("Open Last Export")
        self.open_button.clicked.connect(self.open_last)
        self.open_button.hide()
        foot.addWidget(self.open_button)
        col.addLayout(foot)
        self.root.addWidget(panel)
        self.preview = preview_box()
        self.root.addWidget(self.preview, 1)
        self.saved: Path | None = None
        self.content = ""
        self.refresh()

    def on_show(self) -> None:
        self.refresh()

    def on_report(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        report = self.app.report
        for button in (*self.save_buttons, self.copy_button):
            button.setEnabled(bool(report))
        if not report:
            self.content = ""
            self.preview.setPlainText("Run a scan to preview and export a report.")
            return
        self.content = render_text(build_payload(report, self.app.analysis, self.anonymize.isChecked()))
        self.preview.setPlainText(self.content)

    def _say(self, text: str, color: str = t.MUTED) -> None:
        self.message.setText(text)
        self.message.setStyleSheet(f"color:{color}; border:none; background:transparent;")

    def copy(self) -> None:
        from PySide6.QtGui import QGuiApplication
        QGuiApplication.clipboard().setText(self.content)
        self._say("Text report copied to the clipboard.", t.PASS[1])

    def save(self, extension: str, path: str = "") -> bool | None:
        """True if saved, False if it failed, None if nothing was attempted."""
        if not self.app.report:
            return None
        if not path:
            path, _ = QFileDialog.getSaveFileName(self, "Save report", default_filename(extension),
                                                  FILTERS[extension])
        if not path:
            return None
        if not path.lower().endswith(f".{extension}"):
            path += f".{extension}"
        try:
            self.saved = save_report(path, self.app.report, self.app.analysis, self.anonymize.isChecked())
        except Exception as exc:         # disk errors, a file open in a viewer, or a layout problem
            self._say(f"Could not export: {exc}", t.FAIL[1])
            return False
        kind = "anonymized " if self.anonymize.isChecked() else ""
        self._say(f"Saved {kind}{extension.upper()} report to {path}", t.PASS[1])
        self.open_button.setVisible(extension != "json")
        return True

    def open_last(self) -> None:
        if self.saved and self.saved.is_file():
            open_unelevated(str(self.saved))
