"""Wireshark / TShark page."""
from __future__ import annotations

import shutil
import threading
import time
from tkinter import filedialog

import customtkinter as ctk

from engine import wireshark_tool as ws
from engine.external import open_unelevated

from . import theme as t
from .blocks import NoticeBlock, ResultBlock, SectionBlock
from .views.base import View
from .widgets import Card, Progress, WrapLabel, option_menu, primary_button, secondary_button


class WiresharkView(View):
    title = "Wireshark / TShark"
    subtitle = "Timed packet capture on this PC, explained in plain English"

    def __init__(self, master, app, finder=ws.find_tools, lister=ws.list_interfaces):
        super().__init__(master, app)
        self.finder, self.lister = finder, lister
        self.tools: ws.Tools | None = None
        self.interfaces: dict[str, str] = {}     # menu label -> device
        self.job: ws.Capture | None = None
        self.capture_path = None
        self.insight_blocks: list[ResultBlock] = []
        self._listing = False

        self.guide = Card(self, fg_color=t.WARN[0], border_color="#FDE68A")
        self.guide.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(self.guide, text="Wireshark (tshark) was not found on this PC", font=t.font(14, True),
                     text_color=t.WARN[1]).grid(row=0, column=0, sticky="w", padx=16, pady=(12, 0))
        WrapLabel(self.guide, "Download the installer, keep TShark and Npcap selected, install under Program "
                              "Files, then click Re-detect.", size=12, color=t.WARN[1]).grid(
            row=1, column=0, sticky="ew", padx=16)
        buttons = ctk.CTkFrame(self.guide, fg_color="transparent")
        buttons.grid(row=2, column=0, sticky="w", padx=12, pady=(8, 12))
        primary_button(buttons, "Open Download Page", lambda: open_unelevated(ws.DOWNLOAD_URL),
                       width=170).pack(side="left", padx=4)
        secondary_button(buttons, "Copy Install Command", lambda: self._clipboard(ws.INSTALL_COMMAND),
                         width=170).pack(side="left", padx=4)
        secondary_button(buttons, "Re-detect", self.detect).pack(side="left", padx=4)

        form = Card(self)
        form.grid(row=2, column=0, sticky="ew", padx=24, pady=(0, 6))
        form.grid_columnconfigure(0, weight=1)
        self.interface = option_menu(form, ["No interfaces yet"], width=220, dynamic_resizing=False)
        self.interface.grid(row=0, column=0, sticky="ew", padx=(14, 4), pady=(12, 6))
        secondary_button(form, "Refresh", self.load_interfaces, width=76).grid(row=0, column=1, padx=4, pady=(12, 6))
        self.filter = option_menu(form, [f.label for f in ws.FILTERS.values()], width=190,
                                  command=lambda _: self._describe())
        self.filter.grid(row=0, column=2, padx=4, pady=(12, 6))
        self.duration = option_menu(form, [f"{s} s" for s in ws.DURATIONS], width=80)
        self.duration.grid(row=0, column=3, padx=4, pady=(12, 6))
        self.start_button = primary_button(form, "Start Capture", self.toggle, width=124)
        self.start_button.grid(row=0, column=4, padx=(4, 14), pady=(12, 6))
        self.authorized = ctk.BooleanVar(master=self, value=False)
        ctk.CTkCheckBox(form, text="I am authorized to capture traffic on this network", variable=self.authorized,
                        font=t.font(12), text_color=t.TEXT, fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER,
                        border_color=t.BORDER_STRONG, checkbox_width=18, checkbox_height=18,
                        border_width=2, corner_radius=4).grid(row=1, column=0, columnspan=5, sticky="w",
                                                              padx=14, pady=2)
        self.description = WrapLabel(form, "", size=11, color=t.MUTED)
        self.description.grid(row=2, column=0, columnspan=5, sticky="ew", padx=14)
        self.progress = Progress(form)
        self.progress.grid(row=3, column=0, columnspan=5, sticky="ew", padx=14, pady=(4, 0))
        self.status = WrapLabel(form, "Ready.", size=11, color=t.MUTED)
        self.status.grid(row=4, column=0, columnspan=5, sticky="ew", padx=14, pady=(2, 8))

        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.grid(row=3, column=0, sticky="ew", padx=24, pady=(0, 4))
        self.open_button = secondary_button(actions, "Open in Wireshark", self.open_capture, width=150, height=30)
        self.save_button = secondary_button(actions, "Save .pcap As\u2026", self.save_capture, width=130, height=30)
        self.delete_button = secondary_button(actions, "Delete Capture", self.delete_capture, width=120, height=30)
        for button in (self.open_button, self.save_button, self.delete_button):
            button.pack(side="left", padx=(0, 8))
        ctk.CTkLabel(actions, text="Captures can contain sensitive data.", font=t.font(11),
                     text_color=t.MUTED).pack(side="right")

        self.list = self.feed(4)
        self._describe()
        self._show([], "Choose an interface and filter, then start a capture.")
        self.detect()
        self._enable_file_buttons()

    # -- helpers
    def selected_filter(self) -> ws.Filter:
        return next(f for f in ws.FILTERS.values() if f.label == self.filter.get())

    def _describe(self):
        self.description.configure(text=self.selected_filter().hint)

    def _say(self, text, color=t.MUTED):
        self.status.configure(text=text, text_color=color)

    def _clipboard(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self._say("Copied to the clipboard.", t.PASS[1])

    def _enable_file_buttons(self):
        exists = bool(self.capture_path and self.capture_path.is_file() and not self.job)
        self.open_button.configure(state="normal" if exists and self.tools and self.tools.gui else "disabled")
        for button in (self.save_button, self.delete_button):
            button.configure(state="normal" if exists else "disabled")

    def _ready(self):
        self.start_button.configure(state="normal" if self.tools and self.interfaces else "disabled")

    def _show(self, insights, notice=""):
        self.insight_blocks = [
            ResultBlock(i, i.status.value in ("FAIL", "WARN"), "Copy Filter",
                        "Wireshark display filter  \u00b7  paste it into Wireshark's filter bar",
                        "From this capture only") for i in insights]
        blocks = [SectionBlock("Findings"), *self.insight_blocks] if insights else [NoticeBlock(notice)]
        self.list.set_blocks(blocks)

    # -- detection
    def detect(self):
        self.tools = self.finder()
        self.interfaces = {}
        self._listing = False          # a listing for the previous tools is now irrelevant
        if self.tools:
            self.guide.grid_remove()
            self._say(f"TShark found: {self.tools.tshark}")
        else:
            self.guide.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 6))
            self._say("Install Wireshark to enable capture.", t.WARN[1])
        self._ready()

    def on_show(self):
        if not self.job and not self.tools:
            self.detect()
        if self.tools and not self.interfaces:
            self.load_interfaces()

    def load_interfaces(self):
        if not self.tools or self._listing or self.job:
            return
        self._listing = True
        self._say("Listing capture interfaces\u2026")
        tools = self.tools

        def work():  # tshark -D can take several seconds
            try:
                self.app.post("capture", tools, "interfaces", self.lister(tools))
            except RuntimeError as exc:
                self.app.post("capture", tools, "interface_error", str(exc))
        threading.Thread(target=work, daemon=True).start()

    # -- capture
    def toggle(self):
        if self.job:
            self.job.cancel()
            self._say("Stopping\u2026")
        else:
            self.start()

    def start(self):
        if not self.tools or self.interface.get() not in self.interfaces:
            return
        if not self.authorized.get():
            self._say("Confirm that you are authorized to capture on this network.", t.FAIL[1])
            return
        chosen = self.selected_filter()
        seconds = int(self.duration.get().split()[0])
        try:
            path = ws.new_capture_path(chosen.key)
            job = ws.Capture(self.tools, self.interfaces[self.interface.get()], chosen, seconds, path)
        except (OSError, ValueError) as exc:
            self._say(str(exc), t.FAIL[1])
            return
        self.job, self.capture_path = job, None
        self._enable_file_buttons()
        self._show([], f"Capturing for {seconds} seconds. {chosen.hint}")
        self.start_button.configure(text="Stop")
        self._started = time.monotonic()
        self._tick(job)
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
            except Exception as exc:  # report it rather than leaving the page stuck
                self.app.post("capture", job, "error", str(exc))
        threading.Thread(target=work, daemon=True).start()

    def _tick(self, job):
        if job is not self.job:
            return
        elapsed = time.monotonic() - self._started
        if elapsed < job.seconds:
            self.progress.set(elapsed / job.seconds)
            self._say(f"Capturing\u2026 {job.seconds - elapsed:.0f} s left")
            self.after(200, self._tick, job)

    def event(self, job, kind, value):
        if kind in ("interfaces", "interface_error") and job is not self.tools:
            return
        if kind == "interfaces":
            self._listing = False
            self.interfaces = {}
            for item in value:
                label = item.name if item.name not in self.interfaces else f"{item.name} ({item.device[-8:]})"
                self.interfaces[label] = item.device
            names = list(self.interfaces)
            self.interface.configure(values=names)
            active = self.app.adapter
            self.interface.set(active if active in self.interfaces else names[0])
            self._say(f"{len(names)} interface(s) available.")
            self._ready()
        elif kind == "interface_error":
            self._listing = False
            self._say(value, t.FAIL[1])
        elif job is not self.job:
            return
        elif kind == "analysing":
            self.progress.set(1)
            self._say("Analysing packets\u2026")
        else:
            self.job = None
            self.start_button.configure(text="Start Capture")
            if job.path.is_file():
                self.capture_path = job.path
            if kind == "done":
                self.progress.set(1)
                self._show(value)
                self._say(ws.headline(value), t.TEXT_2)
            elif kind == "cancelled":
                self.progress.set(0)
                self._discard(job.path)
                self._show([], "Capture stopped and discarded.")
                self._say("Capture stopped.", t.WARN[1])
            else:
                self.progress.set(0)
                self._show([], "No findings: the capture did not complete.")
                self._say(value, t.FAIL[1])
            self._enable_file_buttons()

    # -- capture file
    def open_capture(self):
        if self.capture_path and self.capture_path.is_file():
            open_unelevated(str(self.capture_path))
            self._say("Opening the capture\u2026 If nothing appears, use Save As and open it from Wireshark.")

    def save_capture(self):
        if not (self.capture_path and self.capture_path.is_file()):
            return
        target = filedialog.asksaveasfilename(parent=self, defaultextension=".pcap",
                                              initialfile=self.capture_path.name, filetypes=[("PCAP", "*.pcap")])
        if not target:
            return
        try:
            shutil.copyfile(self.capture_path, target)
        except OSError as exc:
            self._say(f"Could not save: {exc}", t.FAIL[1])
            return
        self._say(f"Saved to {target}", t.PASS[1])

    def _discard(self, path):
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            self._say(f"Could not delete {path}: {exc}", t.FAIL[1])
            return False
        if self.capture_path == path:
            self.capture_path = None
        return True

    def delete_capture(self):
        if self.capture_path and self._discard(self.capture_path):
            self._say("Capture deleted.", t.PASS[1])
        self._enable_file_buttons()

    def shutdown(self):
        if self.job:
            self.job.cancel()
