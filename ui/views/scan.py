from __future__ import annotations

import customtkinter as ctk

from core.models import ScanOptions
from core.netutil import is_valid_target

from .. import theme as t
from ..widgets import Card, ResultCard, SummaryBanner, entry, primary_button, secondary_button
from .base import View, clear

FILTERS = {"All": None, "Issues": ("FAIL", "WARN"), "Passed": ("PASS",), "Other": ("INFO", "SKIP")}


class ScanView(View):
    title = "Full 360° Scan"
    subtitle = "Layer 1 to Layer 7 diagnostics with AI root-cause analysis"

    def __init__(self, master, app):
        super().__init__(master, app)
        panel = Card(self)
        panel.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 10))
        panel.grid_columnconfigure(4, weight=1)
        self.run_button = primary_button(panel, "Run Scan", app.start_scan, width=130)
        self.run_button.grid(row=0, column=0, padx=(14, 6), pady=12)
        self.cancel_button = secondary_button(panel, "Cancel", app.cancel_scan, width=80, state="disabled")
        self.cancel_button.grid(row=0, column=1, padx=(0, 14))
        self.smb = entry(panel, "File server (TCP 445), optional", 220)
        self.smb.grid(row=0, column=2, padx=4)
        self.rdp = entry(panel, "RDP host (TCP 3389), optional", 220)
        self.rdp.grid(row=0, column=3, padx=4)
        self.progress = ctk.CTkProgressBar(panel, height=8, corner_radius=4, fg_color=t.SUBTLE,
                                           progress_color=t.ACCENT)
        self.progress.grid(row=1, column=0, columnspan=5, sticky="ew", padx=14)
        self.progress.set(0)
        self.status = ctk.CTkLabel(panel, text="Ready.", font=t.font(12), text_color=t.MUTED, anchor="w")
        self.status.grid(row=2, column=0, columnspan=5, sticky="w", padx=14, pady=(4, 8))

        self.filter = ctk.CTkSegmentedButton(
            self, values=list(FILTERS), command=lambda _: self._render_cards(), font=t.font(12, True),
            fg_color=t.SUBTLE, selected_color=t.ACCENT, selected_hover_color=t.ACCENT_HOVER,
            unselected_color=t.SUBTLE, unselected_hover_color=t.BORDER, text_color=t.TEXT, height=34)
        # selected segment needs white text, which CTk cannot style separately
        for button in self.filter._buttons_dict.values():
            button.configure(width=84)
        self.filter.set("All")
        self.filter.grid(row=2, column=0, sticky="w", padx=24, pady=(0, 8))
        self._style_filter()

        body = self.body = self.scroller(3)
        self.banner_slot = ctk.CTkFrame(body, fg_color="transparent")
        self.banner_slot.grid(row=0, column=0, sticky="ew", padx=12)
        self.banner_slot.grid_columnconfigure(0, weight=1)
        self.cards = ctk.CTkFrame(body, fg_color="transparent")
        self.cards.grid(row=1, column=0, sticky="ew", padx=12)
        self.cards.grid_columnconfigure(0, weight=1)
        self.result_cards: list[ResultCard] = []
        self._target = 0.0
        self._animating = False
        self._placeholder("Press Run Scan to start. Results appear here as expandable cards.")

    def _style_filter(self):
        selected = self.filter.get()
        for name, button in self.filter._buttons_dict.items():
            button.configure(text_color=t.SURFACE if name == selected else t.TEXT)

    def _placeholder(self, text):
        clear(self.cards)
        ctk.CTkLabel(self.cards, text=text, font=t.font(13), text_color=t.MUTED).grid(row=0, column=0, pady=40)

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
        self.run_button.configure(state="disabled", text="Scanning…")
        self.cancel_button.configure(state="normal")
        clear(self.banner_slot)
        self.banner_slot.configure(height=1)
        self.result_cards = []
        self._placeholder("Running silent, read-only diagnostics…")
        self.progress.set(0)
        self._target = 0.02
        self._animate()

    def scan_progress(self, done, total, label):
        self._target = done / total
        self.status.configure(text=f"{done}/{total}  ·  {label}", text_color=t.MUTED)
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

    def on_report(self):
        report = self.app.report
        clear(self.banner_slot)
        SummaryBanner(self.banner_slot, self.app.analysis, partial=report.cancelled).grid(
            row=0, column=0, sticky="ew", pady=(0, 12))
        self._render_cards()
        self.body._parent_canvas.yview_moveto(0)

    def _render_cards(self):
        self._style_filter()
        if not self.app.report:
            return
        clear(self.cards)
        self.result_cards = []
        wanted = FILTERS[self.filter.get()]
        shown = [r for r in self.app.report.results if not wanted or r.status.value in wanted]
        if not shown:
            self._placeholder("No results in this filter.")
            return
        layer, row = None, 0
        for result in shown:
            if result.layer != layer:
                layer = result.layer
                ctk.CTkLabel(self.cards, text=layer, font=t.font(13, True), text_color=t.TEXT_2).grid(
                    row=row, column=0, sticky="w", pady=(8, 2))
                row += 1
            card = ResultCard(self.cards, result)
            card.grid(row=row, column=0, sticky="ew", pady=4)
            if result.status.value == "FAIL":
                card.toggle()
            self.result_cards.append(card)
            row += 1
