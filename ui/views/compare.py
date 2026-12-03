from __future__ import annotations

from tkinter import filedialog

import customtkinter as ctk

from core.compare import compare_reports, load_report
from core.export import build_payload

from .. import theme as t
from ..widgets import Badge, Card, WrapLabel, primary_button, secondary_button
from .base import View, clear


class CompareView(View):
    title = "Compare PCs"
    subtitle = "Put a broken PC next to a working one and see exactly what differs"

    def __init__(self, master, app):
        super().__init__(master, app)
        panel = Card(self)
        panel.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 10))
        panel.grid_columnconfigure(1, weight=1)
        self.reports: dict[str, dict] = {}
        self.labels = {}
        for row, (side, title) in enumerate((("a", "PC A (problem)"), ("b", "PC B (working)"))):
            ctk.CTkLabel(panel, text=title, font=t.font(13, True), text_color=t.TEXT).grid(
                row=row, column=0, sticky="w", padx=16, pady=10)
            label = ctk.CTkLabel(panel, text="No report loaded", font=t.font(12), text_color=t.MUTED,
                                 anchor="w", width=10)
            label.grid(row=row, column=1, sticky="ew", padx=8)
            self.labels[side] = label
            secondary_button(panel, "Load JSON…", lambda s=side: self.browse(s)).grid(row=row, column=2, padx=4)
            secondary_button(panel, "Use current scan", lambda s=side: self.use_current(s), width=140).grid(
                row=row, column=3, padx=(4, 14))
        primary_button(panel, "Compare", self.compare).grid(row=2, column=0, sticky="w", padx=16, pady=(4, 14))
        self.message = WrapLabel(panel, "Export a JSON report on each PC (Export & Reports), with anonymize "
                                        "turned off so values can be compared.", size=12, color=t.MUTED)
        self.message.grid(row=2, column=1, columnspan=3, sticky="ew", padx=8)
        self.table = ctk.CTkFrame(self.scroller(2), fg_color="transparent")
        self.table.grid(row=0, column=0, sticky="ew", padx=12)
        self.table.grid_columnconfigure(0, weight=1)

    def _error(self, text):
        self.message.configure(text=text, text_color=t.FAIL[1])

    def set_report(self, side: str, data: dict, source: str):
        self.reports[side] = data
        host = data.get("system", {}).get("hostname", "Unknown")
        self.labels[side].configure(text=f"{host}  ·  {source}", text_color=t.TEXT)
        clear(self.table)

    def browse(self, side: str):
        path = filedialog.askopenfilename(parent=self, filetypes=[("NetGit JSON report", "*.json")])
        if not path:
            return
        try:
            self.set_report(side, load_report(path), path.replace("\\", "/").rsplit("/", 1)[-1])
        except ValueError as exc:
            self._error(str(exc))

    def use_current(self, side: str):
        if not self.app.report:
            self._error("Run a scan on this PC first.")
            return
        self.set_report(side, build_payload(self.app.report, self.app.analysis), "current scan")

    def compare(self):
        clear(self.table)
        if len(self.reports) < 2:
            self._error("Load both reports first.")
            return
        try:
            differences = compare_reports(self.reports["a"], self.reports["b"])
        except (KeyError, TypeError, AttributeError) as exc:
            self._error(f"A report is incomplete or damaged: {exc}")
            return
        note = f"{len(differences)} difference(s). Rows marked KEY involve a failure or IP settings."
        if any(r.get("anonymized") for r in self.reports.values()):
            note += " Warning: anonymized placeholders cannot be compared reliably between PCs."
        self.message.configure(text=note, text_color=t.TEXT_2)
        if not differences:
            ctk.CTkLabel(self.table, text="No differences found in statuses or key settings.",
                         font=t.font(13), text_color=t.MUTED).grid(row=0, column=0, pady=40)
            return
        for row, diff in enumerate(differences):
            card = Card(self.table, corner_radius=10)
            card.grid(row=row, column=0, sticky="ew", pady=3)
            card.grid_columnconfigure(1, weight=3, uniform="col")
            card.grid_columnconfigure((2, 3), weight=4, uniform="col")
            Badge(card, "KEY" if diff.important else "DIFF", t.FAIL if diff.important else t.INFO).grid(
                row=0, column=0, padx=12, pady=10)
            WrapLabel(card, f"{diff.title}\n{diff.item}", size=12, bold=True).grid(row=0, column=1, sticky="ew")
            for column, (name, value) in enumerate((("PC A", diff.left), ("PC B", diff.right)), 2):
                WrapLabel(card, f"{name}\n{value}", size=12, color=t.TEXT_2).grid(
                    row=0, column=column, sticky="ew", padx=8, pady=8)
