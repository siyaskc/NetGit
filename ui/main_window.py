"""Main window: owns shared state and moves background results onto the Tk thread."""
from __future__ import annotations

import os
import queue
import sys
import threading

import customtkinter as ctk

from core import osinfo
from core.connectors import ConfigStore, ConnectorError, Http
from core.runner import IS_WINDOWS, Runner
from core.scanner import Scanner
from core.snapshot import Snapshot
from core.updater import check_for_update
from engine import analyze
from engine.scan_plan import Engines
from engine.external import open_unelevated

from . import glass
from .repaint import RepaintGuard
from . import theme as t
from .shell import CHECK_LABEL, Header, Sidebar
from .update_banner import UpdateBanner

from .pages import VIEW_SPECS


class LazyViews(dict):
    """`views[name]` builds that page on first use; `built()` lists only the pages that exist."""

    def __init__(self, container, app, specs=VIEW_SPECS):
        super().__init__()
        self.container, self.app, self.specs = container, app, specs

    def __missing__(self, key):
        import importlib
        module, name = self.specs[key]
        view = getattr(importlib.import_module(module), name)(self.container, self.app)
        view.grid(row=0, column=0, sticky="nsew")
        if key != self.app.current:
            view.lower()                       # a page built in the background must not cover the visible one
        self[key] = view
        if self.app.report is not None:        # a page opened after a scan starts out showing that scan
            view.on_report()
        return view

    def built(self, *names):
        return [self[n] for n in (names or tuple(self)) if n in self.keys()]


def resource_path(*parts: str) -> str:
    """Works from source and from a PyInstaller bundle."""
    root = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(root, *parts)


def is_elevated() -> bool | None:
    """Administrator on Windows, root on Linux; None when it cannot be told."""
    return osinfo.is_admin()


class NetGitApp(ctk.CTk):
    def __init__(self, runner: Runner | None = None, store: ConfigStore | None = None,
                 http: Http | None = None, automation: bool = True, engines: Engines | None = None):
        t.apply()
        super().__init__(fg_color=t.BG)
        self.title("NetGit — Network Diagnostic & AI Troubleshooting Advisor")
        # screen size is in physical pixels; CustomTkinter geometry is in scaled units
        scale = ctk.ScalingTracker.get_window_scaling(self)
        width = min(1240, int(self.winfo_screenwidth() / scale) - 40)
        height = min(800, int(self.winfo_screenheight() / scale) - 90)
        self.geometry(f"{width}x{height}")
        self.minsize(min(1040, width), min(600, height))
        icon = resource_path("assets", "netgit.ico")
        if IS_WINDOWS and os.path.exists(icon):
            self.iconbitmap(icon)

        self.runner = runner or Runner()
        self.scanner = Scanner(self.runner)
        self.store = store or ConfigStore()
        self.http = http or Http()
        self.engines = engines or Engines()   # network functions behind the optional scan modules
        self.automation = automation          # False: never send automatic alerts or uploads
        self.report = None
        self.analysis = None
        self.gateway = ""
        self.subnet = ""
        self.adapter = ""
        self.info_ready = False
        self.scanning = False
        self._events: queue.Queue = queue.Queue()
        self._closing = False

        self.grid_columnconfigure(2, weight=1)
        self.grid_rowconfigure(3, weight=1)
        self._checking = False
        self.sidebar = Sidebar(self, self.show, lambda: self.check_updates(manual=True), self._set_update_check,
                               self.store.setting("update_check"), self.open_verify)
        self.sidebar.grid(row=0, column=0, rowspan=4, sticky="nsw", padx=(12, 0), pady=12)
        self.header = Header(self, self.refresh_info, is_elevated(), on_run=self.run_from_header,
                             on_search=self.search_checks)
        self.header.grid(row=0, column=2, sticky="ew", padx=12, pady=(12, 0))
        container = ctk.CTkFrame(self, fg_color=t.BG, corner_radius=0)
        container.grid(row=3, column=2, sticky="nsew")
        self.banner = UpdateBanner(self, self.open_release, lambda: self.banner.grid_remove(), self.open_verify)
        container.grid_columnconfigure(0, weight=1)
        container.grid_rowconfigure(0, weight=1)
        self.views = LazyViews(container, self)
        self.current = ""
        self.show("dashboard")
        self.guard = RepaintGuard(self)                         # no black boxes after minimize / restore
        self.guard.on_restore(self._restored)
        self.window_hint = glass.apply_window_hints(self)      # Windows 11 title bar tint; no-op elsewhere
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(60, self._drain)
        # nothing slow runs before the window is on screen: the adapter probe, the next page and the update
        # check all start from the event loop once the shell has painted
        self.update_idletasks()
        self.after(50, self.refresh_info)
        self.after(250, self._warm)
        if self.automation and self.store.setting("update_check"):
            self.after(1500, self.check_updates)      # let the window settle first

    def run_from_header(self):
        self.show("scan")
        self.start_scan()

    def search_checks(self, text: str):
        """The header search filters whichever page can filter (results lists); others ignore it."""
        view = self.views[self.current]
        apply = getattr(view, "apply_filter", None)
        if apply:
            apply(text)

    def _restored(self):
        for view in self.views.built():
            view.on_restore()

    def _warm(self):
        """Build the Scan page while the engineer is still looking at the dashboard."""
        if not self._closing:
            self.views["scan"]

    # -- updates
    def check_updates(self, manual: bool = False):
        if manual:
            self.sidebar.update_button.configure(text="Checking\u2026", state="disabled")
        if self._checking:
            return          # the running check will report the outcome
        self._checking = True

        def work():
            try:
                self.post("update", manual, check_for_update(self.http), "")
            except ConnectorError as exc:
                self.post("update", manual, None, str(exc))
            except Exception as exc:  # an update check must never disturb the app
                self.post("update", manual, None, type(exc).__name__)
        threading.Thread(target=work, daemon=True).start()

    def _on_update(self, manual, update, error):
        self._checking = False
        if update:
            self.banner.show_update(update)
            self.banner.grid(row=2, column=2, sticky="ew", padx=24, pady=(12, 0))
        if str(self.sidebar.update_button.cget("state")) == "disabled" or manual:
            text = "Update available" if update else "Check failed. Retry" if error else "You're up to date"
            self.sidebar.update_button.configure(text=text, state="normal")
            self.after(6000, lambda: self.sidebar.update_button.configure(text=CHECK_LABEL))

    def open_verify(self, update=None):
        """The checksum dialog: hashes a downloaded file here and compares it with the published values."""
        from .verify_dialog import VerifyDialog
        existing = getattr(self, "verify_dialog", None)
        if existing is not None and existing.winfo_exists():
            existing.lift()
            return existing
        self.verify_dialog = VerifyDialog(self, self.http, update or getattr(self.banner, "update_info", None))
        return self.verify_dialog

    def open_release(self, update):
        if update:
            open_unelevated(update.url)

    def _set_update_check(self, enabled: bool):
        try:
            self.store.update(settings={"update_check": enabled})
        except ConnectorError:
            self.sidebar.auto_updates.set(self.store.setting("update_check"))

    def show(self, key: str):
        self.current = key
        # every page stays laid out; raising it avoids the flicker of re-gridding
        self.views[key].tkraise()
        self.sidebar.select(key)
        self.views[key].on_show()

    # -- background work; Tk is only touched from _drain
    def post(self, kind: str, *data):
        self._events.put((kind, data))

    def _drain(self):
        if self._closing:
            return
        try:
            for _ in range(200):
                kind, data = self._events.get_nowait()
                getattr(self, f"_on_{kind}")(*data)
        except queue.Empty:
            pass
        finally:
            if not self._closing:
                self.after(60, self._drain)

    def refresh_info(self):
        def work():
            self.post("info", Snapshot.collect(self.runner))
        threading.Thread(target=work, daemon=True).start()

    def _on_info(self, snapshot: Snapshot):
        self.header.update_info(snapshot.header_info())
        self._remember(snapshot)
        if self.current in ("watch", "nmap"):
            self.views[self.current].on_show()

    def _remember(self, snapshot: Snapshot):
        self.gateway = snapshot.gateway
        self.subnet = snapshot.local_subnet
        self.adapter = snapshot.header_info().get("adapter", "")
        self.info_ready = True

    def start_scan(self):
        if self.scanning:
            return
        view = self.views["scan"]
        plan = view.plan()
        if plan is None:
            return
        self.scanning = True
        view.scan_started()
        self._set_run_enabled(False)

        def work():
            try:
                report = self.scanner.scan(
                    plan.options, lambda done, total, label, result: self.post("progress", done, total, label, result),
                    checks=plan.checks, stages=plan.stages, profile=plan.profile)
                self.post("done", report, analyze(report.results, report.unselected))
            except Exception as exc:  # show it instead of dying silently on a thread
                self.post("error", str(exc))
        threading.Thread(target=work, daemon=True).start()

    def cancel_scan(self):
        if self.scanning:
            self.scanner.cancel()
            self.views["scan"].cancel_button.configure(state="disabled")

    def _on_progress(self, done, total, label, result=None):
        self.views["scan"].scan_progress(done, total, label, result)

    def _set_run_enabled(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        self.header.run_button.configure(state=state)
        for view in self.views.built("dashboard"):
            view.run_button.configure(state=state)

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
        self.views["scan"].scan_finished(
            f"{state} in {report.duration_s} s  ·  {counts['PASS']} pass, {counts['WARN']} warn, "
            f"{counts['FAIL']} fail, {counts['SKIP']} skipped")
        for view in self.views.built("scan", "dashboard", "export", "connectors"):
            view.on_report()
        if self.automation:
            self.views["connectors"].scan_completed(report, analysis)

    def _on_error(self, message):
        self._scan_ended()
        self.views["scan"].scan_finished(f"Scan failed: {message}", failed=True)

    def _on_ai(self, job, kind, value):
        self.views["assistant"].event(job, kind, value)

    def _on_nmap(self, job, kind, value):
        self.views["nmap"].event(job, kind, value)

    def _on_capture(self, job, kind, value):
        self.views["wireshark"].event(job, kind, value)

    def _on_connector(self, section, kind, value):
        self.views["connectors"].event(section, kind, value)

    def _on_watch(self, monitor, data):
        self.views["watch"].sample(monitor, data)

    def close(self):
        self._closing = True
        self.scanner.cancel()
        for name in ("watch", "nmap", "wireshark", "connectors"):
            for view in self.views.built(name):     # pages that were never opened have nothing to stop
                getattr(view, "stop" if name == "watch" else "shutdown")()
        self.destroy()
