from __future__ import annotations

import customtkinter as ctk

from core.models import ScanOptions
from core.netutil import is_valid_target

from .. import theme as t
from ..blocks import BannerBlock, NoticeBlock, ResultBlock, SectionBlock
from ..widgets import Card, entry, primary_button, secondary_button
from .base import View

FILTERS = {"All": None, "Issues": ("FAIL", "WARN"), "Passed": ("PASS",), "Other": ("INFO", "SKIP")}


class ScanView(View):
    title = "Full 360\u00b0 Scan"
    subtitle = "Layer 1 to Layer 7 diagnostics with AI root-cause analysis"

    def __init__(self, master, app):
        super().__init__(master, app)
        panel = Card(self)
        panel.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 8))
        panel.grid_columnconfigure(4, weight=1)
        self.run_button = primary_button(panel, "Run Scan", app.start_scan, width=120)
        self.run_button.grid(row=0, column=0, padx=(14, 6), pady=(12, 10))
        self.cancel_button = secondary_button(panel, "Cancel", app.cancel_scan, width=76, state="disabled")
        self.cancel_button.grid(row=0, column=1, padx=(0, 14), pady=(12, 10))
        self.smb = entry(panel, "File server (TCP 445), optional", 220)
        self.smb.grid(row=0, column=2, padx=4, pady=(12, 10))
        self.rdp = entry(panel, "RDP host (TCP 3389), optional", 220)
        self.rdp.grid(row=0, column=3, padx=4, pady=(12, 10))
        self.progress = ctk.CTkProgressBar(panel, height=6, corner_radius=3, fg_color=t.SUBTLE,
                                           progress_color=t.ACCENT)
        self.progress.grid(row=1, column=0, columnspan=5, sticky="ew", padx=14)
        self.progress.set(0)
        self.status = ctk.CTkLabel(panel, text="Ready.", font=t.font(11), text_color=t.MUTED, anchor="w",
                                   height=18)
        self.status.grid(row=2, column=0, columnspan=5, sticky="w", padx=14, pady=(4, 8))

        self.filter = ctk.CTkSegmentedButton(
            self, values=list(FILTERS), command=lambda _: self._render(), font=t.font(11, True),
            fg_color=t.SUBTLE, selected_color=t.ACCENT, selected_hover_color=t.ACCENT_HOVER,
            unselected_color=t.SUBTLE, unselected_hover_color=t.BORDER, text_color=t.TEXT, height=30)
        for button in self.filter._buttons_dict.values():
            button.configure(width=80)
        self.filter.set("All")
        self.filter.grid(row=2, column=0, sticky="w", padx=24, pady=(0, 6))
        self._style_filter()

        self.list = self.feed(3)
        self.result_blocks: list[ResultBlock] = []
        self._expanded: set[str] = set()
        self._target = 0.0
        self._animating = False
        self._placeholder("Press Run Scan to start. Results appear here as expandable cards.")

    def _style_filter(self):
        selected = self.filter.get()
        for name, button in self.filter._buttons_dict.items():
            button.configure(text_color=t.SURFACE if name == selected else t.TEXT)

    def _placeholder(self, text):
        self.result_blocks = []
        self.list.set_blocks([NoticeBlock(text)])

    def options(self) -> ScanOptions | None:
        """Validated options, or None (with a message) if a target is invalid."""
        values = {}
        for key, box in (("smb_host", self.smb), ("rdp_host", self.rdp)):
            text = box.get().strip()
            if text and not is_valid_target(text):
                self.status.configure(text=f"'{text}' is not a valid host name or IP address.",
                                      text_color=t.FAIL[1])
                return None
            values[key] = text
        return ScanOptions(**values)

    # -- scan lifecycle (called by the app on the Tk thread)
    def scan_started(self):
        self.run_button.configure(state="disabled", text="Scanning\u2026")
        self.cancel_button.configure(state="normal")
        self._placeholder("Running silent, read-only diagnostics\u2026")
        self.progress.set(0)
        self._target = 0.02
        self._animate()

    def scan_progress(self, done, total, label):
        self._target = done / total
        self.status.configure(text=f"{done}/{total}  \u00b7  {label}", text_color=t.MUTED)
        self._animate()

    def _animate(self):
        if self._animating:
            return
        self._animating = True
        self._step()

    def _step(self):
        current = self.progress.get()
        if abs(self._target - current) < 0.004:
            self.progress.set(self._target)
            self._animating = False
            return
        self.progress.set(current + (self._target - current) * 0.2)
        self.after(16, self._step)

    def scan_finished(self, message: str, failed: bool = False):
        self.run_button.configure(state="normal", text="Run Scan")
        self.cancel_button.configure(state="disabled")
        self.status.configure(text=message, text_color=t.FAIL[1] if failed else t.MUTED)
        if failed:
            self._placeholder("The scan did not complete.")
        else:
            self._target = 1.0
            self._animate()

    def note(self, message: str, failed: bool = False):
        """Appends the outcome of an automatic action to the status line."""
        text = f"{self.status.cget('text')}  \u00b7  {message}"
        self.status.configure(text=text, **({"text_color": t.FAIL[1]} if failed else {}))

    def on_report(self):
        self._expanded = {r.check_id for r in self.app.report.results if r.status.value == "FAIL"}
        self.result_blocks = []
        self._render()

    def _render(self):
        self._style_filter()
        report = self.app.report
        if not report:
            return
        # remember what the user opened when switching filters
        for block in self.result_blocks:
            (self._expanded.add if block.expanded else self._expanded.discard)(block.result.check_id)
        wanted = FILTERS[self.filter.get()]
        shown = [r for r in report.results if not wanted or r.status.value in wanted]
        blocks = [BannerBlock(self.app.analysis, partial=report.cancelled)]
        self.result_blocks = []
        layer = None
        for result in shown:
            if result.layer != layer:
                layer = result.layer
                blocks.append(SectionBlock(layer))
            block = ResultBlock(result, result.check_id in self._expanded)
            blocks.append(block)
            self.result_blocks.append(block)
        if not shown:
            blocks.append(NoticeBlock("No results in this filter."))
        self.list.set_blocks(blocks)
        self.list.to_top()
