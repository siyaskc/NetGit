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
from . import theme as t
from .ai_assistant_tab import AssistantView
from .connectors_view import ConnectorsView
from .nmap_view import NmapView
from .shell import CHECK_LABEL, Header, Sidebar
from .update_banner import UpdateBanner
from .views.compare import CompareView
from .views.dashboard import DashboardView
from .views.export import ExportView
from .views.scan import ScanView
from .views.watch import WatchView
from .wireshark_view import WiresharkView

VIEWS = {"dashboard": DashboardView, "scan": ScanView, "watch": WatchView,
         "compare": CompareView, "assistant": AssistantView, "nmap": NmapView, "wireshark": WiresharkView,
         "connectors": ConnectorsView, "export": ExportView}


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
        self.sidebar.grid(row=0, column=0, rowspan=4, sticky="nsw")
        ctk.CTkFrame(self, width=1, fg_color=t.BORDER_STRONG, corner_radius=0).grid(row=0, column=1, rowspan=4, sticky="ns")
        self.header = Header(self, self.refresh_info, is_elevated())
        self.header.grid(row=0, column=2, sticky="ew")
        ctk.CTkFrame(self, height=1, fg_color=t.BORDER, corner_radius=0).grid(row=1, column=2, sticky="ew")
        container = ctk.CTkFrame(self, fg_color=t.BG, corner_radius=0)
        container.grid(row=3, column=2, sticky="nsew")
        self.banner = UpdateBanner(self, self.open_release, lambda: self.banner.grid_remove(), self.open_verify)
        container.grid_columnconfigure(0, weight=1)
        container.grid_rowconfigure(0, weight=1)
        self.views = {key: cls(container, self) for key, cls in VIEWS.items()}
        for view in self.views.values():
            view.grid(row=0, column=0, sticky="nsew")
        self.current = ""
        self.show("dashboard")
        self.window_hint = glass.apply_window_hints(self)      # Windows 11 title bar tint; no-op elsewhere
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(60, self._drain)
        self.refresh_info()
        if self.automation and self.store.setting("update_check"):
            self.after(1500, self.check_updates)      # let the window settle first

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
        self.views["dashboard"].run_button.configure(state="disabled")

        def work():
            try:
                report = self.scanner.scan(
                    plan.options, lambda done, total, label, _: self.post("progress", done, total, label),
                    checks=plan.checks, stages=plan.stages, profile=plan.profile)
                self.post("done", report, analyze(report.results, report.unselected))
            except Exception as exc:  # show it instead of dying silently on a thread
                self.post("error", str(exc))
        threading.Thread(target=work, daemon=True).start()

    def cancel_scan(self):
        if self.scanning:
            self.scanner.cancel()
            self.views["scan"].cancel_button.configure(state="disabled")

    def _on_progress(self, done, total, label):
        self.views["scan"].scan_progress(done, total, label)

    def _scan_ended(self):
        self.scanning = False
        self.views["dashboard"].run_button.configure(state="normal")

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
        for name in ("scan", "dashboard", "export", "connectors"):
            self.views[name].on_report()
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
        self.views["watch"].stop()
        self.views["nmap"].shutdown()
        self.views["wireshark"].shutdown()
        self.views["connectors"].shutdown()
        self.destroy()
