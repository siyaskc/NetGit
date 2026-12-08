from __future__ import annotations

import time
import tkinter

import customtkinter as ctk

from core.models import ScanOptions
from core.netutil import is_valid_target
from engine.scan_plan import Targets, build_plan

from .. import theme as t
from ..blocks import BannerBlock, NoticeBlock, ResultBlock, SectionBlock
from ..profile_card import ProfileCard
from ..widgets import Badge, Card, CircularProgress, Segmented, primary_button, secondary_button
from .base import View

FILTERS = {"All": None, "Issues": ("FAIL", "WARN"), "Passed": ("PASS",), "Other": ("INFO", "SKIP")}
EXPORTS = (("PDF report (.pdf)", "pdf"), ("HTML report (.html)", "html"), ("Text file (.txt)", "txt"))


def section_note(results) -> str:
    counts: dict[str, int] = {}
    for item in results:
        counts[item.status.value] = counts.get(item.status.value, 0) + 1
    return "  ·  ".join(f"{counts[s]} {s.lower()}" for s in ("FAIL", "WARN", "PASS", "INFO", "SKIP")
                             if s in counts)


class ScanView(View):
    title = "Full 360° Scan"
    subtitle = "Choose a profile, then run Layer 1 to Layer 7 diagnostics with AI root-cause analysis"

    def __init__(self, master, app):
        super().__init__(master, app)
        self.card = ProfileCard(self)
        self.card.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 8))
        self.smb, self.rdp = self.card.entries["smb"], self.card.entries["rdp"]

        bar = Card(self)
        bar.grid(row=2, column=0, sticky="ew", padx=24, pady=(0, 8))
        bar.grid_columnconfigure(1, weight=1)
        self.ring = CircularProgress(bar, size=112, thickness=10)
        self.ring.grid(row=0, column=0, rowspan=3, padx=(16, 14), pady=12)
        self.phase = ctk.CTkLabel(bar, text="Ready to scan", font=t.font(13, True), text_color=t.TEXT,
                                  anchor="w", height=20, width=10)
        self.phase.grid(row=0, column=1, sticky="sew", padx=(0, 10), pady=(14, 0))
        self.status = ctk.CTkLabel(bar, text="Ready.", font=t.font(11), text_color=t.MUTED, anchor="w",
                                   height=18, width=10)
        self.status.grid(row=1, column=1, sticky="ew", padx=(0, 10))
        live = ctk.CTkFrame(bar, fg_color="transparent")
        live.grid(row=2, column=1, sticky="new", padx=(0, 10), pady=(2, 12))
        self.elapsed = ctk.CTkLabel(live, text="0:00", font=t.font(11, True), text_color=t.TEXT_2, height=18)
        self.elapsed.pack(side="left", padx=(0, 12))
        self.count = ctk.CTkLabel(live, text="0 / 0 checks", font=t.font(11), text_color=t.TEXT_2, height=18)
        self.count.pack(side="left", padx=(0, 12))
        self.live_badges = {}
        for name, colors in (("PASS", t.PASS), ("WARN", t.WARN), ("FAIL", t.FAIL)):
            badge = Badge(live, f"0 {name.lower()}", colors, width=64)
            badge.pack(side="left", padx=(0, 4))
            self.live_badges[name] = badge
        actions = ctk.CTkFrame(bar, fg_color="transparent")
        actions.grid(row=0, column=2, rowspan=3, padx=(0, 16))
        self.run_button = primary_button(actions, "Run Scan", app.start_scan, width=132)
        self.run_button.pack(pady=(0, 6))
        self.cancel_button = secondary_button(actions, "Cancel", app.cancel_scan, width=132, state="disabled")
        self.cancel_button.pack()
        self.query = ""
        self._started = 0.0
        self._tick_job = None
        self._live = {"PASS": 0, "WARN": 0, "FAIL": 0}

        self.tools = ctk.CTkFrame(self, fg_color="transparent")
        self.tools.grid(row=3, column=0, sticky="ew", padx=24, pady=(0, 6))
        self.tools.grid_columnconfigure(1, weight=1)
        self.filter = Segmented(self.tools, FILTERS, command=lambda _: self._render(), width=74)
        self.filter.set("All")
        self.filter.grid(row=0, column=0, sticky="w")
        self.fold_button = secondary_button(self.tools, "Collapse sections", self.toggle_all, width=132, height=30)
        self.fold_button.grid(row=0, column=2, padx=(0, 8))
        self.export_button = primary_button(self.tools, "Export  ▾", self.show_export_menu, width=108)
        self.export_button.configure(height=30)
        self.export_button.grid(row=0, column=3)
        self.tools.grid_remove()                  # nothing to filter or export before the first scan
        self.export_menu: tkinter.Menu | None = None

        self.list = self.feed(4)
        self.result_blocks: list[ResultBlock] = []
        self.sections: list[SectionBlock] = []
        self._expanded: set[str] = set()
        self._closed: set[str] = set()
        self._placeholder("Pick a profile and press Run Scan. Results appear here as expandable cards.")

    def _placeholder(self, text):
        self.result_blocks, self.sections = [], []
        self.list.set_blocks([NoticeBlock(text)])

    def _refuse(self, message: str):
        self.status.configure(text=message, text_color=t.FAIL[1])
        return None

    def plan(self):
        """What to run, or None (with a message) if the selection or a target is not usable."""
        card = self.card
        for name in ("smb", "rdp"):
            text = card.text(name)
            if text and not is_valid_target(text):
                card.set_expanded(True)
                card.set_targets(True)
                return self._refuse(f"'{text}' is not a valid host name or IP address.")
        if "sweep" in card.selected() and not card.authorized.get():
            return self._refuse("Tick the authorization box to run the LAN sweep, or untick that module.")
        try:
            return build_plan(card.selected(), Targets(card.text("sweep"), card.text("tls"), card.text("sites")),
                              ScanOptions(smb_host=card.text("smb"), rdp_host=card.text("rdp")), self.app.engines)
        except ValueError as exc:
            card.set_expanded(True)
            if card.selected():
                card.set_targets(True)
            return self._refuse(str(exc))

    # -- scan lifecycle (called by the app on the Tk thread)
    def scan_started(self):
        self.run_button.configure(state="disabled", text="Scanning\u2026")
        self.cancel_button.configure(state="normal")
        self.card.set_targets(False)
        self.card.set_expanded(False)             # give the results the room
        self.tools.grid_remove()
        self.status.configure(text="Starting\u2026", text_color=t.MUTED)
        self.phase.configure(text="Starting\u2026")
        self._placeholder("Running silent, read-only diagnostics\u2026")
        self._live = {"PASS": 0, "WARN": 0, "FAIL": 0}
        self._show_live(0, 0)
        self.ring.reset("in progress")
        self.ring.set_target(0.02, "in progress")
        self._started = time.monotonic()
        self._tick()

    def _show_live(self, done, total):
        self.count.configure(text=f"{done} / {total} checks")
        for name, badge in self.live_badges.items():
            badge.configure(text=f"{self._live[name]} {name.lower()}")

    def _tick(self):
        seconds = int(time.monotonic() - self._started)
        self.elapsed.configure(text=f"{seconds // 60}:{seconds % 60:02d}")
        self._tick_job = self.after(500, self._tick)

    def _stop_tick(self):
        if self._tick_job is not None:
            self.after_cancel(self._tick_job)
            self._tick_job = None

    def scan_progress(self, done, total, label, result=None):
        if result is not None and result.status.value in self._live:
            self._live[result.status.value] += 1
        layer = getattr(result, "layer", "") or label
        self.phase.configure(text=layer if len(layer) <= 60 else layer[:59] + "\u2026")
        label = label if len(label) <= 90 else label[:89] + "\u2026"
        self.status.configure(text=label, text_color=t.MUTED)
        self._show_live(done, total)
        self.ring.set_target(done / max(total, 1), "in progress")

    def scan_finished(self, message: str, failed: bool = False):
        self._stop_tick()
        self.run_button.configure(state="normal", text="Run Scan")
        self.cancel_button.configure(state="disabled")
        self.status.configure(text=message, text_color=t.FAIL[1] if failed else t.MUTED)
        if self.app.report:
            self.tools.grid()
        if failed:
            self.phase.configure(text="Scan failed")
            self.ring.set_target(0.0, "failed")
            self._placeholder("The scan did not complete.")
        else:
            self.phase.configure(text="Scan cancelled" if self.app.report and self.app.report.cancelled
                                 else "Scan complete")
            self.ring.set_target(1.0, "complete")

    def on_restore(self):
        super().on_restore()
        self.ring.resume()

    def apply_filter(self, text: str):
        self.query = text.lower()
        if self.app.report:
            self._render()

    def note(self, message: str, failed: bool = False):
        """Appends the outcome of an automatic action to the status line."""
        text = f"{self.status.cget('text')}  ·  {message}"
        self.status.configure(text=text, **({"text_color": t.FAIL[1]} if failed else {}))

    def on_report(self):
        self._expanded = {r.check_id for r in self.app.report.results if r.status.value == "FAIL"}
        self._closed = set()
        self.result_blocks = []
        self.tools.grid()
        self._render()

    # -- sections
    def toggle_section(self, layer: str):
        self._closed.symmetric_difference_update({layer})
        self._render(keep_position=True)

    def toggle_all(self):
        layers = {r.layer for r in self.app.report.results} if self.app.report else set()
        self._closed = set() if layers <= self._closed else layers
        self._render()

    def _render(self, keep_position: bool = False):
        report = self.app.report
        if not report:
            return
        # remember what the user opened when switching filters
        for block in self.result_blocks:
            (self._expanded.add if block.expanded else self._expanded.discard)(block.result.check_id)
        wanted = FILTERS[self.filter.get()]
        shown = [r for r in report.results if not wanted or r.status.value in wanted]
        if self.query:
            shown = [r for r in shown if self.query in " ".join(
                (r.check_id, r.title, r.status.value, r.layer, r.summary)).lower()]
        blocks = [BannerBlock(self.app.analysis, partial=report.cancelled)]
        self.result_blocks, self.sections = [], []
        layers: dict[str, list] = {}
        for result in shown:
            layers.setdefault(result.layer, []).append(result)
        for layer, results in layers.items():
            closed = layer in self._closed
            section = SectionBlock(layer, section_note(results), closed,
                                   lambda name=layer: self.toggle_section(name))
            blocks.append(section)
            self.sections.append(section)
            if closed:
                continue
            for result in results:
                block = ResultBlock(result, result.check_id in self._expanded)
                blocks.append(block)
                self.result_blocks.append(block)
        if not shown:
            blocks.append(NoticeBlock("No results in this filter."))
        everything = {r.layer for r in report.results}
        self.fold_button.configure(text="Expand sections" if everything <= self._closed else "Collapse sections")
        self.list.set_blocks(blocks, keep_position)
        if not keep_position:
            self.list.to_top()

    # -- quick export
    def build_export_menu(self) -> tkinter.Menu:
        if self.export_menu is None:
            menu = tkinter.Menu(self, tearoff=False, bg=t.SURFACE, fg=t.TEXT, activebackground=t.ACCENT_SOFT,
                                activeforeground=t.ACCENT_HOVER, selectcolor=t.ACCENT, relief="flat",
                                font=(t.FAMILY, 10))
            for label, extension in EXPORTS:
                menu.add_command(label=label, command=lambda e=extension: self.export(e))
            menu.add_separator()
            menu.add_checkbutton(label="Anonymize sensitive data", variable=self.app.views["export"].anonymize)
            self.export_menu = menu
        return self.export_menu

    def show_export_menu(self):
        menu, button = self.build_export_menu(), self.export_button
        try:
            right = button.winfo_rootx() + button.winfo_width()
            menu.tk_popup(right - menu.winfo_reqwidth(), button.winfo_rooty() + button.winfo_height() + 2)
        finally:
            menu.grab_release()

    def export(self, extension: str):
        page = self.app.views["export"]
        outcome = page.save(extension)
        if outcome is None:
            return              # the save dialog was closed
        self.status.configure(text=page.message.cget("text"), text_color=t.PASS[1] if outcome else t.FAIL[1])
