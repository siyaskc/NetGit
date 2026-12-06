from __future__ import annotations

import customtkinter as ctk

from .. import theme as t
from ..blocks import BannerBlock, NoticeBlock, ResultBlock, SectionBlock, TilesBlock
from ..widgets import Card, WrapLabel, primary_button, secondary_button
from .base import View


class DashboardView(View):
    title = "Dashboard"
    subtitle = "Network health at a glance"

    def __init__(self, master, app):
        super().__init__(master, app)
        hero = Card(self)
        hero.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 12))
        hero.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(hero, text="AI Network Troubleshooting Assistant", font=t.font(15, True),
                     text_color=t.TEXT, height=22).grid(row=0, column=0, sticky="w", padx=18, pady=(14, 0))
        WrapLabel(hero, "Checks cable to cloud: adapter, IP, gateway, firewall, services, uptime, DNS, proxy and VPN. "
                        "Pick networking and security modules on the Scan page. Nothing changes your settings.",
                  size=12, color=t.TEXT_2).grid(row=1, column=0, sticky="ew", padx=18, pady=(0, 14))
        actions = ctk.CTkFrame(hero, fg_color="transparent")
        actions.grid(row=0, column=1, rowspan=2, padx=16)
        self.run_button = primary_button(actions, "Run Scan", self._run, width=132)
        self.run_button.pack(side="left", padx=6)
        secondary_button(actions, "Scan Profile", lambda: app.show("scan")).pack(side="left")
        self.list = self.feed(2)
        self.on_report()

    def _run(self):
        self.app.show("scan")
        self.app.start_scan()

    def on_report(self):
        report, analysis = self.app.report, self.app.analysis
        if not report:
            self.list.set_blocks([TilesBlock(None), NoticeBlock(
                "No scan yet. Run a Full 360\u00b0 Scan to get an AI root-cause summary.")])
            return
        issues = [r for r in report.results if r.status.value in ("FAIL", "WARN")]
        issues.sort(key=lambda r: r.status.value != "FAIL")
        blocks = [TilesBlock(report.counts()),
                  BannerBlock(analysis, show_steps=False, partial=report.cancelled),
                  SectionBlock("Top findings" if issues else "No failed or warning checks")]
        blocks += [ResultBlock(r) for r in issues[:5]]
        self.list.set_blocks(blocks)
