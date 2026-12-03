from __future__ import annotations

import customtkinter as ctk

from .. import theme as t
from ..widgets import Card, ResultCard, StatTile, SummaryBanner, WrapLabel, primary_button, secondary_button
from .base import View, clear


class DashboardView(View):
    title = "Dashboard"
    subtitle = "Network health at a glance"

    def __init__(self, master, app):
        super().__init__(master, app)
        body = self.body = self.scroller(1)
        hero = Card(body)
        hero.grid(row=0, column=0, sticky="ew", padx=12, pady=(0, 12))
        hero.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(hero, text="AI Network Troubleshooting Assistant", font=t.font(17, True),
                     text_color=t.TEXT).grid(row=0, column=0, sticky="w", padx=20, pady=(16, 0))
        WrapLabel(hero, "Checks cable to cloud: adapter, IP, gateway, firewall, services, DNS, proxy and VPN. "
                        "NetGit only reads and tests; it never changes your settings.",
                  size=12, color=t.TEXT_2).grid(row=1, column=0, sticky="ew", padx=20, pady=(2, 16))
        actions = ctk.CTkFrame(hero, fg_color="transparent")
        actions.grid(row=0, column=1, rowspan=2, padx=18)
        self.run_button = primary_button(actions, "Run Full 360° Scan", self._run, width=180)
        self.run_button.pack(side="left", padx=6)
        secondary_button(actions, "Watch Mode", lambda: app.show("watch")).pack(side="left")

        tiles = ctk.CTkFrame(body, fg_color="transparent")
        tiles.grid(row=1, column=0, sticky="ew", padx=6, pady=(0, 12))
        self.tiles = {}
        for column, (key, label) in enumerate((("PASS", "PASS"), ("WARN", "WARN"), ("FAIL", "FAIL"),
                                               ("SKIP", "SKIPPED"))):
            tiles.grid_columnconfigure(column, weight=1, uniform="tile")
            tile = StatTile(tiles, label, t.STATUS[key])
            tile.grid(row=0, column=column, sticky="ew", padx=6)
            self.tiles[key] = tile
        self.results = ctk.CTkFrame(body, fg_color="transparent")
        self.results.grid(row=2, column=0, sticky="ew", padx=12)
        self.results.grid_columnconfigure(0, weight=1)
        self.on_report()

    def _run(self):
        self.app.show("scan")
        self.app.start_scan()

    def on_report(self):
        clear(self.results)
        report, analysis = self.app.report, self.app.analysis
        if not report:
            for tile in self.tiles.values():
                tile.value.configure(text="–")
            empty = Card(self.results)
            empty.grid(row=0, column=0, sticky="ew")
            ctk.CTkLabel(empty, text="No scan yet. Run a Full 360° Scan to get an AI root-cause summary.",
                         font=t.font(13), text_color=t.MUTED).pack(pady=36)
            return
        counts = report.counts()
        for key, tile in self.tiles.items():
            tile.value.configure(text=str(counts[key]))
        SummaryBanner(self.results, analysis, show_steps=False, partial=report.cancelled).grid(
            row=0, column=0, sticky="ew", pady=(0, 12))
        issues = [r for r in report.results if r.status.value in ("FAIL", "WARN")]
        issues.sort(key=lambda r: r.status.value != "FAIL")
        ctk.CTkLabel(self.results, text="Top findings" if issues else "No failed or warning checks",
                     font=t.font(14, True), text_color=t.TEXT).grid(row=1, column=0, sticky="w", pady=(0, 6))
        for index, result in enumerate(issues[:5]):
            ResultCard(self.results, result).grid(row=index + 2, column=0, sticky="ew", pady=4)
