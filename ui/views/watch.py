from __future__ import annotations

import tkinter

import customtkinter as ctk

from core.watch import WatchMonitor

from .. import repaint
from .. import theme as t
from ..widgets import (Badge, Card, WrapLabel, entry, option_menu, primary_button, secondary_button,
                       set_text, textbox)
from .base import View, clear

INTERVALS = {"1 s": 1.0, "2 s": 2.0, "5 s": 5.0}
STATS = [("sent", "Sent"), ("loss", "Loss"), ("avg", "Average"), ("jitter", "Jitter"),
         ("range", "Min / Max"), ("drops", "Drops")]


class TargetPanel(Card):
    def __init__(self, master, target: str):
        super().__init__(master)
        self.grid_columnconfigure(tuple(range(len(STATS))), weight=1, uniform="stat")
        ctk.CTkLabel(self, text=target, font=t.font(15, True), text_color=t.TEXT).grid(
            row=0, column=0, columnspan=4, sticky="w", padx=16, pady=(12, 4))
        self.badge = Badge(self, "WAITING", t.SKIP, width=90)
        self.badge.grid(row=0, column=len(STATS) - 1, sticky="e", padx=16, pady=(12, 4))
        self.values = {}
        for column, (key, label) in enumerate(STATS):
            ctk.CTkLabel(self, text=label, font=t.font(11), text_color=t.MUTED, height=16).grid(
                row=1, column=column, sticky="w", padx=16)
            value = ctk.CTkLabel(self, text="–", font=t.font(14, True), text_color=t.TEXT, height=22)
            value.grid(row=2, column=column, sticky="w", padx=16)
            self.values[key] = value
        self.canvas = tkinter.Canvas(self, height=48, bg=t.BG, highlightthickness=0)
        self.canvas.grid(row=3, column=0, columnspan=len(STATS), sticky="ew", padx=16, pady=(8, 14))
        self.history: list = []
        self.canvas.bind("<Configure>", lambda _: None if repaint.is_quiet(self) else self._plot())

    def update_stats(self, data: dict):
        def ms(value):
            return "–" if value is None else f"{value} ms"

        latency = data["latency"]
        if latency is None:
            self.badge.set("LOST", t.FAIL)
        elif latency > 100:
            self.badge.set(f"{latency} ms", t.WARN)
        else:
            self.badge.set(f"{latency} ms", t.PASS)
        text = {"sent": str(data["sent"]), "loss": f"{data['loss']}%", "avg": ms(data["avg"]),
                "jitter": ms(data["jitter"]),
                "range": "–" if data["min"] is None else f"{data['min']} / {data['max']} ms",
                "drops": str(data["drops"])}
        for key, label in self.values.items():
            label.configure(text=text[key])
        self.history = data["recent"]
        self._plot()

    def _plot(self):
        canvas = self.canvas
        canvas.delete("all")
        width, height = canvas.winfo_width(), canvas.winfo_height()
        if not self.history or width < 20:
            return
        peak = max([v for v in self.history if v is not None] + [20])
        slot = width / 120
        for index, value in enumerate(self.history):
            x = index * slot
            if value is None:
                canvas.create_rectangle(x, 0, x + max(slot - 1, 1), height, fill="#F87171", width=0)
            else:
                bar = max(3, value / peak * (height - 6))
                canvas.create_rectangle(x, height - bar, x + max(slot - 1, 1), height, fill=t.ACCENT, width=0)


class WatchView(View):
    title = "Watch Mode"
    subtitle = "Continuous ping and jitter monitor to catch intermittent drops"

    def __init__(self, master, app):
        super().__init__(master, app)
        panel = Card(self)
        panel.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 10))
        panel.grid_columnconfigure(0, weight=1)
        self.targets = entry(panel, "Targets, comma separated (e.g. 192.168.1.1, 8.8.8.8)", 360)
        self.targets.grid(row=0, column=0, sticky="ew", padx=(14, 8), pady=12)
        self.interval = option_menu(panel, list(INTERVALS), width=80)
        self.interval.grid(row=0, column=1, padx=4)
        self.start_button = primary_button(panel, "Start Watching", self.toggle, width=140)
        self.start_button.grid(row=0, column=2, padx=4)
        secondary_button(panel, "Copy Log", self.copy_log, width=90).grid(row=0, column=3, padx=(4, 14))
        self.verdict = WrapLabel(panel, "Not running.", size=12, color=t.TEXT_2)
        self.verdict.grid(row=1, column=0, columnspan=4, sticky="ew", padx=14, pady=(0, 10))
        body = self.scroller(2)
        self.panels_frame = ctk.CTkFrame(body, fg_color="transparent")
        self.panels_frame.grid(row=0, column=0, sticky="ew", padx=12)
        self.panels_frame.grid_columnconfigure(0, weight=1)
        idle = Card(self.panels_frame)
        idle.grid(row=0, column=0, sticky="ew", pady=5)
        ctk.CTkLabel(idle, text="Press Start Watching to see live latency, loss and jitter for each target.",
                     font=t.font(12), text_color=t.MUTED).pack(padx=16, pady=28)
        log_card = Card(body)
        log_card.grid(row=1, column=0, sticky="ew", padx=12, pady=10)
        ctk.CTkLabel(log_card, text="Drop and recovery log", font=t.font(13, True), text_color=t.TEXT).pack(
            anchor="w", padx=14, pady=(10, 4))
        self.log = textbox(log_card, height=150)
        self.log.pack(fill="x", padx=14, pady=(0, 14))
        self.log_lines: list[str] = []
        set_text(self.log, "No drops recorded.")
        self.monitor: WatchMonitor | None = None
        self.panels: dict[str, TargetPanel] = {}

    def on_show(self):
        if not self.targets.get().strip() and self.app.info_ready:
            self.targets.insert(0, ", ".join(t_ for t_ in (self.app.gateway, "8.8.8.8", "1.1.1.1") if t_))

    def toggle(self):
        if self.monitor:
            self.stop()
        else:
            self.start()

    def start(self):
        names = [v.strip() for v in self.targets.get().split(",") if v.strip()]
        if len(names) > 6:
            self.verdict.configure(text="Use at most 6 targets.", text_color=t.FAIL[1])
            return
        try:
            monitor = WatchMonitor(names, runner=self.app.runner, interval=INTERVALS[self.interval.get()])
        except ValueError as exc:
            self.verdict.configure(text=str(exc), text_color=t.FAIL[1])
            return
        gateway = self.app.gateway

        def on_sample(sample, stats):  # monitor thread: copy data, never touch widgets
            self.app.post("watch", monitor, {
                "target": sample.target, "latency": sample.latency_ms, "sent": stats.sent,
                "loss": stats.loss_pct, "avg": stats.avg_ms, "jitter": stats.jitter_ms,
                "min": stats.min_ms, "max": stats.max_ms, "drops": stats.drops,
                "recent": list(stats.recent), "events": list(monitor.events),
                "verdict": monitor.verdict(gateway)})

        monitor.on_sample = on_sample
        self.monitor = monitor
        clear(self.panels_frame)
        self.panels = {}
        for row, name in enumerate(monitor.stats):
            self.panels[name] = TargetPanel(self.panels_frame, name)
            self.panels[name].grid(row=row, column=0, sticky="ew", pady=5)
        self.log_lines = []
        set_text(self.log, "No drops recorded.")
        self.verdict.configure(text="Watching…", text_color=t.TEXT_2)
        self.start_button.configure(text="Stop Watching")
        self.targets.configure(state="disabled")
        monitor.start()

    def stop(self):
        if not self.monitor:
            return
        self.monitor.stop()
        self.monitor = None
        self.start_button.configure(text="Start Watching")
        self.targets.configure(state="normal")
        for panel in self.panels.values():
            panel.badge.set("STOPPED", t.SKIP)

    def sample(self, monitor, data):
        if monitor is not self.monitor:
            return  # late sample from a stopped run
        self.panels[data["target"]].update_stats(data)
        self.verdict.configure(text=data["verdict"])
        if data["events"] != self.log_lines:
            self.log_lines = data["events"]
            set_text(self.log, "\n".join(self.log_lines))
            self.log.see("end")

    def copy_log(self):
        self.clipboard_clear()
        self.clipboard_append("\n".join(self.log_lines) or "No drops recorded.")
