"""Main window: shell layout, lazy pages, background-thread results marshalled onto the GUI thread."""
from __future__ import annotations

import importlib
import threading

from PySide6.QtCore import QObject, Qt, QTimer, Signal, Slot
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QGridLayout, QMainWindow, QStackedWidget, QVBoxLayout, QWidget

from core import osinfo
from core.connectors import ConfigStore, ConnectorError, Http
from core.runner import Runner
from core.scanner import Scanner
from core.snapshot import Snapshot
from engine import analyze
from engine.scan_plan import Engines
from core.updater import check_for_update
from engine.external import open_unelevated

from . import assets
from . import theme as t
from .glass import Backdrop
from .pages import PAGE_SPECS
from .shell import CHECK_LABEL, Header, Sidebar
from .verify_dialog import UpdateBanner

TITLE = "NetGit — Network Diagnostic & AI Troubleshooting Advisor"


class Bridge(QObject):
    """Worker threads call post(); the slot runs on the GUI thread (Qt queues the signal)."""
    posted = Signal(str, tuple)


class Pages(dict):
    """`pages[key]` builds that page on first use and adds it to the stack."""

    def __init__(self, stack: QStackedWidget, app, specs=PAGE_SPECS):
        super().__init__()
        self.stack, self.app, self.specs = stack, app, specs

    def __missing__(self, key):
        module, name = self.specs[key]
        page = getattr(importlib.import_module(module), name)(self.app, key)
        self.stack.addWidget(page)
        self[key] = page
        if self.app.report is not None:
            page.on_report()
        return page

    def built(self, *names):
        return [self[n] for n in (names or tuple(self)) if n in self.keys()]


class RestoreGuard(QObject):
    """Keeps minimize / restore / maximize clean.

    Qt repaints the whole window from one backing store, so the old per-canvas redraw race cannot happen. While the
    window is minimized updates are switched off (nothing is painted for a hidden window); on restore they are
    switched back on once, in one batched pass, after the platform has finished the geometry change.
    """

    def __init__(self, window: QMainWindow):
        super().__init__(window)
        self.window = window
        self.minimized = False
        self.passes = 0
        self._pending = False
        self._last = window.windowState()

    def state_changed(self) -> None:
        state = self.window.windowState()
        if state & Qt.WindowState.WindowMinimized:
            self.minimized = True
            self.window.setUpdatesEnabled(False)
        elif self.minimized or state != self._last:
            self.minimized = False
            self.schedule()
        self._last = state

    def schedule(self) -> None:
        if not self._pending:
            self._pending = True
            QTimer.singleShot(0, self.repaint)

    def repaint(self) -> None:
        self._pending = False
        if self.window.windowState() & Qt.WindowState.WindowMinimized:
            return
        self.window.setUpdatesEnabled(True)
        self.window.centralWidget().update()
        self.passes += 1


class NetGitWindow(QMainWindow):
    def __init__(self, runner: Runner | None = None, store: ConfigStore | None = None, http: Http | None = None,
                 automation: bool = True, engines: Engines | None = None):
        super().__init__()
        self.setWindowTitle(TITLE)
        self.setWindowIcon(QIcon(assets.logo(64)))
        self.resize(1280, 820)
        self.setMinimumSize(980, 600)
        self.runner = runner or Runner()
        self.scanner = Scanner(self.runner)
        self.store = store or ConfigStore()
        self.http = http or Http()
        self.automation = automation
        self.engines = engines or Engines()
        self.report = None
        self.analysis = None
        self.gateway = self.subnet = self.adapter = ""
        self.info_ready = False
        self.scanning = False
        self.current = ""
        self._checking = False
        self._closing = False

        self.bridge = Bridge(self)
        self.bridge.posted.connect(self._dispatch)

        root = Backdrop()
        self.setCentralWidget(root)
        grid = QGridLayout(root)
        grid.setContentsMargins(6, 6, 6, 6)
        grid.setSpacing(0)
        self.sidebar = Sidebar(self.store.setting("update_check"))
        self.header = Header(osinfo.is_admin())
        self.stack = QStackedWidget()
        self.pages = Pages(self.stack, self)
        right = QVBoxLayout()
        right.setSpacing(0)
        self.banner = UpdateBanner(self.open_release, self.open_verify)
        right.addWidget(self.header)
        right.addWidget(self.banner)
        right.addWidget(self.stack, 1)
        grid.addWidget(self.sidebar, 0, 0)
        grid.addLayout(right, 0, 1)
        grid.setColumnStretch(1, 1)

        self.sidebar.selected.connect(self.show_page)
        self.sidebar.check_updates.connect(lambda: self.check_updates(manual=True))
        self.sidebar.verify.connect(self.open_verify)
        self.sidebar.auto_updates_changed.connect(self._set_update_check)
        self.header.refresh_clicked.connect(self.refresh_info)
        self.header.run_clicked.connect(self.run_from_header)
        self.header.search_changed.connect(self.search_checks)

        self.guard = RestoreGuard(self)
        self.show_page("dashboard")
        # nothing slow runs before the window is on screen
        QTimer.singleShot(50, self.refresh_info)
        QTimer.singleShot(250, self._warm)
        if self.automation and self.store.setting("update_check"):
            QTimer.singleShot(1500, self.check_updates)

    # -- window state
    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == event.Type.WindowStateChange:
            self.guard.state_changed()

    # -- navigation
    def show_page(self, key: str):
        self.current = key
        page = self.pages[key]
        self.stack.setCurrentWidget(page)
        self.sidebar.select(key)
        page.on_show()

    def _warm(self):
        if not self._closing:
            self.pages["scan"]

    def run_from_header(self):
        self.show_page("scan")
        self.start_scan()

    def search_checks(self, text: str):
        apply = getattr(self.pages[self.current], "apply_filter", None)
        if apply:
            apply(text)

    # -- background results
    def post(self, kind: str, *data):
        self.bridge.posted.emit(kind, data)

    @Slot(str, tuple)
    def _dispatch(self, kind: str, data: tuple):
        if not self._closing:
            getattr(self, f"_on_{kind}")(*data)

    def refresh_info(self):
        threading.Thread(target=lambda: self.post("info", Snapshot.collect(self.runner)), daemon=True).start()

    def _on_info(self, snapshot: Snapshot):
        self.header.update_info(snapshot.header_info())
        self._remember(snapshot)
        if self.current in ("watch", "nmap"):
            self.pages[self.current].on_show()

    def _remember(self, snapshot: Snapshot):
        self.gateway, self.subnet = snapshot.gateway, snapshot.local_subnet
        self.adapter = snapshot.header_info().get("adapter", "")
        self.info_ready = True

    # -- updates
    def check_updates(self, manual: bool = False):
        if manual:
            self.sidebar.update_button.setText("Checking…")
            self.sidebar.update_button.setEnabled(False)
        if self._checking:
            return
        self._checking = True

        def work():
            try:
                self.post("update", manual, check_for_update(self.http), "")
            except ConnectorError as exc:
                self.post("update", manual, None, str(exc))
            except Exception as exc:       # an update check must never disturb the app
                self.post("update", manual, None, type(exc).__name__)
        threading.Thread(target=work, daemon=True).start()

    def _on_update(self, manual, update, error):
        self._checking = False
        self.update_info = update
        if update:
            self.banner.show_update(update)
        button = self.sidebar.update_button
        if manual or not button.isEnabled():
            button.setText("Update available" if update else "Check failed. Retry" if error else "You're up to date")
            button.setEnabled(True)
            QTimer.singleShot(6000, lambda: button.setText(CHECK_LABEL))

    def open_verify(self, update=None):
        """The checksum dialog: hashes a downloaded file here and compares it with the published values."""
        from .verify_dialog import VerifyDialog
        existing = getattr(self, "verify_dialog", None)
        if existing is not None and existing.isVisible():
            existing.raise_()
            return existing
        self.verify_dialog = VerifyDialog(self, self.http, update or getattr(self.banner, "update_info", None))
        self.verify_dialog.show()
        return self.verify_dialog

    def open_release(self, update):
        if update:
            open_unelevated(update.url)

    def _set_update_check(self, enabled: bool):
        try:
            self.store.update(settings={"update_check": enabled})
        except ConnectorError:
            self.sidebar.auto_updates.setChecked(self.store.setting("update_check"))

    def start_scan(self):
        if self.scanning:
            return
        page = self.pages["scan"]
        plan = page.plan()
        if plan is None:
            return
        self.scanning = True
        page.scan_started()
        self._set_run_enabled(False)

        def work():
            try:
                report = self.scanner.scan(
                    plan.options, lambda done, total, label, result: self.post("progress", done, total, label, result),
                    checks=plan.checks, stages=plan.stages, profile=plan.profile)
                self.post("done", report, analyze(report.results, report.unselected))
            except Exception as exc:       # show it instead of dying silently on a thread
                self.post("error", str(exc))
        threading.Thread(target=work, daemon=True).start()

    def cancel_scan(self):
        if self.scanning:
            self.scanner.cancel()
            self.pages["scan"].cancel_button.setEnabled(False)

    def _set_run_enabled(self, enabled: bool):
        self.header.run_button.setEnabled(enabled)
        for page in self.pages.built("dashboard"):
            page.run_button.setEnabled(enabled)

    def _on_progress(self, done, total, label, result=None):
        self.pages["scan"].scan_progress(done, total, label, result)

    def _scan_ended(self):
        self.scanning = False
        self._set_run_enabled(True)

    def _on_done(self, report, analysis):
        self._scan_ended()
        self.report, self.analysis = report, analysis
        self.header.update_info(report.system)
        self._remember(report.snapshot)
        counts = report.counts()
        state = "Cancelled (partial results)" if report.cancelled else "Scan complete"
        self.pages["scan"].scan_finished(
            f"{state} in {report.duration_s} s  \u00b7  {counts['PASS']} pass, {counts['WARN']} warn, "
            f"{counts['FAIL']} fail, {counts['SKIP']} skipped")
        for page in self.pages.built("scan", "dashboard", "export", "connectors"):
            page.on_report()
        if self.automation:
            self.pages["connectors"].scan_completed(report, analysis)

    def _on_error(self, message):
        self._scan_ended()
        self.pages["scan"].scan_finished(f"Scan failed: {message}", failed=True)

    def _on_ai(self, job, kind, value):
        self.pages["assistant"].deliver(job, kind, value)

    def _on_nmap(self, job, kind, value):
        self.pages["nmap"].deliver(job, kind, value)

    def _on_capture(self, job, kind, value):
        self.pages["wireshark"].deliver(job, kind, value)

    def _on_connector(self, section, kind, value):
        self.pages["connectors"].deliver(section, kind, value)

    def _on_watch(self, monitor, data):
        self.pages["watch"].sample(monitor, data)

    def closeEvent(self, event):
        self._closing = True
        self.scanner.cancel()
        for name in ("watch", "nmap", "wireshark", "connectors", "assistant"):
            for page in self.pages.built(name):         # pages that were never opened have nothing to stop
                getattr(page, "shutdown", lambda: None)()
        super().closeEvent(event)
