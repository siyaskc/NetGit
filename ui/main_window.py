"""Main window: owns shared state and moves background results onto the Tk thread."""
from __future__ import annotations

import os
import queue
import sys
import threading

import customtkinter as ctk

from core.connectors import ConfigStore, Http
from core.runner import IS_WINDOWS, Runner
from core.scanner import Scanner
from core.snapshot import Snapshot
from engine import analyze

from . import theme as t
from .connectors_view import ConnectorsView
from .nmap_view import NmapView
from .shell import Header, Sidebar
from .views.compare import CompareView
from .views.dashboard import DashboardView
from .views.export import ExportView
from .views.scan import ScanView
from .views.watch import WatchView
from .wireshark_view import WiresharkView

VIEWS = {"dashboard": DashboardView, "scan": ScanView, "watch": WatchView,
         "compare": CompareView, "nmap": NmapView, "wireshark": WiresharkView,
         "connectors": ConnectorsView, "export": ExportView}


def resource_path(*parts: str) -> str:
    """Works from source and from a PyInstaller bundle."""
    root = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(root, *parts)


def is_elevated() -> bool | None:
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return None


class NetGitApp(ctk.CTk):
    def __init__(self, runner: Runner | None = None, store: ConfigStore | None = None,
                 http: Http | None = None, automation: bool = True):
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
        self.grid_rowconfigure(2, weight=1)
        self.sidebar = Sidebar(self, self.show)
        self.sidebar.grid(row=0, column=0, rowspan=3, sticky="nsw")
        ctk.CTkFrame(self, width=1, fg_color=t.BORDER, corner_radius=0).grid(row=0, column=1, rowspan=3, sticky="ns")
        self.header = Header(self, self.refresh_info, is_elevated())
        self.header.grid(row=0, column=2, sticky="ew")
        ctk.CTkFrame(self, height=1, fg_color=t.BORDER, corner_radius=0).grid(row=1, column=2, sticky="ew")
        container = ctk.CTkFrame(self, fg_color=t.BG, corner_radius=0)
        container.grid(row=2, column=2, sticky="nsew")
        container.grid_columnconfigure(0, weight=1)
        container.grid_rowconfigure(0, weight=1)
        self.views = {key: cls(container, self) for key, cls in VIEWS.items()}
        for view in self.views.values():
            view.grid(row=0, column=0, sticky="nsew")
        self.current = ""
        self.show("dashboard")
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(60, self._drain)
        self.refresh_info()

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
        options = view.options()
        if options is None:
            return
        self.scanning = True
        view.scan_started()
        self.views["dashboard"].run_button.configure(state="disabled")

        def work():
            try:
                report = self.scanner.scan(
                    options, lambda done, total, label, _: self.post("progress", done, total, label))
                self.post("done", report, analyze(report.results))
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
