from __future__ import annotations

import customtkinter as ctk

from .. import theme as t
from ..repaint import is_quiet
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
        self.grid_columnconfigure(1, weight=0)
        self.list = self.feed(2)
        self.rail = SummaryRail(self, app)
        self.rail_shown = False
        self.bind("<Configure>", self._layout, add="+")
        self.on_report()

    def _layout(self, _event=None):
        """The summary rail only shows when the page is wide enough; otherwise the feed gets the room."""
        if is_quiet(self):
            return
        wide = self.winfo_width() >= RAIL_MIN_WIDTH
        if wide != self.rail_shown:
            self.rail_shown = wide
            if wide:
                self.rail.grid(row=1, column=1, rowspan=2, sticky="new", padx=(0, 24), pady=(0, 6))
            else:
                self.rail.grid_remove()

    def on_restore(self):
        super().on_restore()
        self._layout()

    def _run(self):
        self.app.show("scan")
        self.app.start_scan()

    def on_report(self):
        report, analysis = self.app.report, self.app.analysis
        self.rail.update_report(report)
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


RAIL_MIN_WIDTH = 980
RAIL_WIDTH = 270


def metrics(report) -> dict[str, str]:
    """Four headline numbers taken from the finished scan; \"-\" where that module was not run."""
    by_id = {r.check_id: r for r in report.results} if report else {}

    def status(check):
        return by_id[check].status.value if check in by_id else None
    latency = by_id.get("latency") or by_id.get("internet")
    value = None
    if latency is not None:
        for key in ("avg_ms", "average_ms", "latency_ms"):
            if key in latency.facts:
                value = f"{latency.facts[key]} ms"
                break
    ports = by_id.get("ports")
    open_ports = None
    if ports is not None:
        found = ports.facts.get("open") or ports.facts.get("open_ports")
        open_ports = str(len(found)) if isinstance(found, (list, tuple, set)) else None
    tls = [r.status.value for r in report.results if r.check_id.startswith("tls_")] if report else []
    tls_state = "-" if not tls else "Fail" if "FAIL" in tls else "Warn" if "WARN" in tls else "OK"
    dns = status("dns")
    return {"Latency": value or "-", "DNS health": {"PASS": "OK", "WARN": "Degraded", "FAIL": "Failing"}.get(dns, "-"),
            "Open ports": open_ports or "-", "TLS status": tls_state}


class SummaryRail(ctk.CTkFrame):
    """Right-hand telemetry card: result distribution, key metrics and the two follow-up actions."""

    def __init__(self, master, app):
        super().__init__(master, width=RAIL_WIDTH, corner_radius=t.RADIUS_HERO, fg_color=t.GLASS_PANEL,
                         border_width=1, border_color=t.GLASS_EDGE_DARK)
        self.app = app
        ctk.CTkLabel(self, text="SUMMARY", font=t.font(10, True), text_color=t.MUTED, height=14).pack(
            anchor="w", padx=18, pady=(14, 4))
        self.bars, self.counts = {}, {}
        for name in ("PASS", "WARN", "FAIL", "INFO", "SKIP"):
            row = ctk.CTkFrame(self, fg_color="transparent")
            row.pack(fill="x", padx=18, pady=2)
            ctk.CTkLabel(row, text=name.title(), font=t.font(11), text_color=t.TEXT_2, width=44, anchor="w",
                         height=16).pack(side="left")
            bar = ctk.CTkProgressBar(row, height=8, corner_radius=4, fg_color=t.GLASS_ACCENT,
                                     progress_color=t.STATUS[name][1], border_width=0)
            bar.set(0)
            bar.pack(side="left", fill="x", expand=True, padx=8)
            count = ctk.CTkLabel(row, text="0", font=t.font(11, True), text_color=t.TEXT, width=24, anchor="e",
                                 height=16)
            count.pack(side="right")
            self.bars[name], self.counts[name] = bar, count
        ctk.CTkLabel(self, text="KEY METRICS", font=t.font(10, True), text_color=t.MUTED, height=14).pack(
            anchor="w", padx=18, pady=(14, 4))
        self.metric_labels = {}
        for name in ("Latency", "DNS health", "Open ports", "TLS status"):
            row = ctk.CTkFrame(self, fg_color=t.GLASS, corner_radius=t.RADIUS_PILL, height=30)
            row.pack(fill="x", padx=14, pady=2)
            ctk.CTkLabel(row, text=name, font=t.font(11), text_color=t.TEXT_2, height=18).pack(
                side="left", padx=(12, 0), pady=5)
            value = ctk.CTkLabel(row, text="-", font=t.font(11, True), text_color=t.TEXT, height=18)
            value.pack(side="right", padx=12)
            self.metric_labels[name] = value
        self.ask_button = primary_button(self, "Ask AI Assistant", lambda: app.show("assistant"), width=200)
        self.ask_button.pack(padx=18, pady=(16, 6))
        self.export_button = secondary_button(self, "Export Report", lambda: app.show("export"), width=200)
        self.export_button.pack(padx=18, pady=(0, 16))

    def update_report(self, report):
        counts = report.counts() if report else {}
        total = max(sum(counts.get(k, 0) for k in self.bars), 1)
        for name, bar in self.bars.items():
            bar.set(counts.get(name, 0) / total)
            self.counts[name].configure(text=str(counts.get(name, 0)))
        for name, value in metrics(report).items():
            self.metric_labels[name].configure(text=value)
