"""Verify a downloaded NetGit file against the SHA-256 checksums published with the release.

The engineer chooses the file; NetGit hashes it on this PC and compares it with GitHub's published values (or a
pasted value). Nothing is downloaded, installed or run; the network is only used when Verify is pressed without a
pasted value.
"""
from __future__ import annotations

import threading

from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import (QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout)

from core.connectors import ConnectorError
from core.osinfo import IS_LINUX
from core.updater import Update, normalize_hash, published_checksums, verify_file

from . import theme as t
from .results import wrap_label
from .widgets import Badge, primary

STATUS = {"match": ("VERIFIED", t.PASS), "mismatch": ("MISMATCH", t.FAIL),
          "unlisted": ("NOT VERIFIED", t.WARN), "unreferenced": ("NOT VERIFIED", t.WARN)}
HOW_TO = "Get-FileHash .\\netgit.exe -Algorithm SHA256" if not IS_LINUX else "sha256sum ./netgit-linux-x86_64"
NOTE = ("The NetGit executables are not code-signed, so Windows SmartScreen may warn on first run. If the "
        "SHA-256 shows VERIFIED, choose More info, then Run anyway. On Linux, run chmod +x on the file first."
        if not IS_LINUX else
        "The NetGit executables are not code-signed. Once the SHA-256 shows VERIFIED, make the file "
        "executable with chmod +x and run it.")


class _Events(QObject):
    status = Signal(str)
    done = Signal(object)
    error = Signal(str)


class VerifyDialog(QDialog):
    def __init__(self, parent, http, update: Update | None = None, picker=None):
        super().__init__(parent)
        self.setWindowTitle("Verify a download")
        self.resize(640, 520)
        self.http, self.update_info = http, update
        self._picker = picker or (lambda: QFileDialog.getOpenFileName(self, "Choose the downloaded NetGit file")[0])
        self.path = ""
        self.result = None
        self._busy = False
        self._stop = threading.Event()
        self.events = _Events()
        self.events.status.connect(lambda s: self._say(s, t.TEXT_2))
        self.events.done.connect(lambda r: self._finish("done", r))
        self.events.error.connect(lambda m: self._finish("error", m))

        col = QVBoxLayout(self)
        col.setContentsMargins(20, 18, 20, 18)
        title = QLabel("Verify a download")
        title.setFont(t.font(15, bold=True))
        col.addWidget(title)
        col.addWidget(wrap_label("Check that the file you downloaded is exactly what was published: its SHA-256 is "
                                 "computed here and compared with the checksums on the GitHub release.", 10, t.TEXT_2))
        row = QHBoxLayout()
        self.file_label = QLabel("No file chosen")
        self.file_label.setStyleSheet(f"color:{t.MUTED}")
        row.addWidget(self.file_label, 1)
        choose = QPushButton("Choose file…")
        choose.clicked.connect(self.choose)
        row.addWidget(choose)
        col.addLayout(row)
        self.expected = QLineEdit()
        self.expected.setPlaceholderText("Expected SHA-256 (optional). Leave empty to use the GitHub release.")
        col.addWidget(self.expected)
        action = QHBoxLayout()
        self.verify_button = primary(QPushButton("Verify"))
        self.verify_button.clicked.connect(self.start)
        action.addWidget(self.verify_button)
        self.status = QLabel("")
        self.status.setStyleSheet(f"color:{t.MUTED}")
        action.addWidget(self.status, 1)
        col.addLayout(action)
        self.verdict = QFrame()
        self.verdict.setObjectName("verdict")
        self.verdict.setStyleSheet(f"QFrame#verdict {{ background:#FFFFFF; border:1px solid {t.BORDER_STRONG}; "
                                   f"border-radius:12px; }}")
        inner = QVBoxLayout(self.verdict)
        self.badge = Badge("", t.INFO)
        self.badge.setFixedWidth(110)
        self.message = wrap_label("", 10, t.TEXT)
        self.digest = wrap_label("", 9, t.TEXT_2, mono=True)
        for w in (self.badge, self.message, self.digest):
            inner.addWidget(w)
        col.addWidget(self.verdict)
        self.verdict.hide()
        col.addStretch()
        col.addWidget(wrap_label(NOTE, 9, t.MUTED))
        col.addWidget(wrap_label(f"Checking by hand: {HOW_TO}", 9, t.MUTED, mono=True))

    def choose(self) -> None:
        path = self._picker()
        if path:
            self.path = str(path)
            self.file_label.setText(self.path.replace("\\", "/").rsplit("/", 1)[-1])
            self.file_label.setStyleSheet(f"color:{t.TEXT}")
            self.verdict.hide()

    def start(self) -> None:
        if self._busy:
            return
        if not self.path:
            self._say("Choose the file to verify first.", t.WARN[1])
            return
        pasted = self.expected.text().strip()
        if pasted and not normalize_hash(pasted):
            self._say("That is not a SHA-256 value (64 hexadecimal characters).", t.FAIL[1])
            return
        self._busy = True
        self.verdict.hide()
        self.verify_button.setEnabled(False)
        self._say("Working…", t.TEXT_2)
        threading.Thread(target=self._work, args=(self.path, pasted), daemon=True).start()

    def _work(self, path: str, pasted: str) -> None:
        try:
            sums, version = {}, ""
            if not pasted:
                self.events.status.emit("Reading the release checksums from GitHub…")
                if self.update_info and self.update_info.checksums:
                    version, sums = self.update_info.version, self.update_info.checksums
                else:
                    version, sums = published_checksums(self.http)
            self.events.status.emit("Computing SHA-256…")
            self.events.done.emit(verify_file(path, sums, pasted, version, self._stop.is_set))
        except InterruptedError:
            return
        except (OSError, ConnectorError) as exc:
            self.events.error.emit(getattr(exc, "strerror", None) or str(exc))
        except Exception as exc:         # a helper must never leave the dialog stuck on "Working"
            self.events.error.emit(type(exc).__name__)

    def _finish(self, kind: str, value) -> None:
        self._busy = False
        self.verify_button.setEnabled(True)
        if kind == "error":
            self._say(f"Could not verify: {value}", t.FAIL[1])
            return
        self.result = value
        label, colors = STATUS[value.status]
        self.badge.set(label, colors)
        self.message.setText(value.message)
        self.digest.setText(f"SHA-256 of your file:\n{value.actual}" +
                            (f"\nExpected:\n{value.expected}" if value.status == "mismatch" and value.expected else ""))
        self._say("", t.TEXT_2)
        self.verdict.show()

    def _say(self, text: str, color: str) -> None:
        self.status.setText(text)
        self.status.setStyleSheet(f"color:{color}")

    def done(self, code) -> None:
        self._stop.set()
        super().done(code)


class UpdateBanner(QFrame):
    """Dismissible notice above the pages when a newer release exists."""

    def __init__(self, on_open, on_verify, parent=None):
        super().__init__(parent)
        self.setObjectName("banner")
        self.setStyleSheet(f"QFrame#banner {{ background:{t.ACCENT_SOFT}; border:1px solid {t.ACCENT_BORDER}; "
                           f"border-radius:12px; }}")
        self.update_info: Update | None = None
        row = QHBoxLayout(self)
        row.setContentsMargins(14, 8, 12, 8)
        row.addWidget(Badge("UPDATE", t.INFO))
        self.message = QLabel("")
        self.message.setFont(t.font(9.5, bold=True))
        self.message.setStyleSheet("border:none; background:transparent;")
        row.addWidget(self.message, 1)
        view = primary(QPushButton("View Release"))
        view.clicked.connect(lambda: on_open(self.update_info))
        verify = QPushButton("Verify Download")
        verify.clicked.connect(lambda: on_verify(self.update_info))
        dismiss = QPushButton("Dismiss")
        dismiss.clicked.connect(self.hide)
        for b in (view, verify, dismiss):
            row.addWidget(b)
        self.hide()

    def show_update(self, update: Update) -> None:
        from core import __version__
        self.update_info = update
        self.message.setText(f"NetGit {update.version} is available. You have {__version__}.")
        self.show()
