"""Nmap Scanner page."""
from __future__ import annotations

import threading
import time
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk

from engine import nmap_tool as nmap
from engine.external import open_unelevated

from . import theme as t
from .views.base import View
from .widgets import (Card, Progress, WrapLabel, entry, option_menu, primary_button, secondary_button, set_text,
                      textbox)

COLUMNS = (("state", "State", 80), ("service", "Service", 130), ("details", "Version / Details", 380))


def style_table(widget) -> None:
    scale = ctk.ScalingTracker.get_widget_scaling(widget)
    style = ttk.Style(widget)
    style.theme_use("clam")
    family, _ = t.face()
    style.configure("NetGit.Treeview", background=t.SURFACE, fieldbackground=t.SURFACE, foreground=t.TEXT,
                    borderwidth=0, rowheight=round(28 * scale), font=(family, -round(12 * scale)))
    head_family, head_weight = t.face("semibold")
    style.configure("NetGit.Treeview.Heading", background=t.SUBTLE, foreground=t.TEXT_2, relief="flat",
                    padding=(8, 6), font=(head_family, -round(11 * scale), head_weight))
    style.map("NetGit.Treeview", background=[("selected", t.ACCENT_SOFT)],
              foreground=[("selected", t.ACCENT_HOVER)])
    style.map("NetGit.Treeview.Heading", background=[("active", t.BORDER)])
    style.layout("NetGit.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])


class NmapView(View):
    title = "Nmap Scanner"
    subtitle = "Host discovery, service versions and vulnerability checks with your installed Nmap"

    def __init__(self, master, app, finder=nmap.find_nmap):
        super().__init__(master, app)
        self.finder = finder
        self.nmap_path: str | None = None
        self.job: nmap.NmapScan | None = None
        self.hosts: list = []
        self.details: dict[str, str] = {}
        self.confirm = messagebox.askyesno

        # shown only when Nmap is missing
        self.guide = Card(self, fg_color=t.WARN[0], border_color="#FDE68A")
        self.guide.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(self.guide, text="Nmap is not installed on this PC", font=t.font(14, True),
                     text_color=t.WARN[1]).grid(row=0, column=0, columnspan=3, sticky="w", padx=16, pady=(12, 0))
        WrapLabel(self.guide, "Download the installer (keep Npcap selected), install under Program Files, "
                              "then click Re-detect.",
                  size=12, color=t.WARN[1]).grid(row=1, column=0, columnspan=3, sticky="ew", padx=16)
        buttons = ctk.CTkFrame(self.guide, fg_color="transparent")
        buttons.grid(row=2, column=0, sticky="w", padx=12, pady=(8, 12))
        primary_button(buttons, "Open Download Page", lambda: open_unelevated(nmap.DOWNLOAD_URL), width=170).pack(
            side="left", padx=4)
        secondary_button(buttons, "Copy Install Command", lambda: self._clipboard(nmap.INSTALL_COMMAND),
                         width=170).pack(side="left", padx=4)
        secondary_button(buttons, "Re-detect", self.detect).pack(side="left", padx=4)

        form = Card(self)
        form.grid(row=2, column=0, sticky="ew", padx=24, pady=(0, 8))
        form.grid_columnconfigure(0, weight=1)
        self.target = entry(form, "Target: 192.168.1.0/24, 192.168.1.10 or 10.0.0.1-50", 300)
        self.target.grid(row=0, column=0, sticky="ew", padx=(14, 6), pady=(12, 6))
        secondary_button(form, "Use my subnet", self.use_subnet, width=120).grid(row=0, column=1, padx=4,
                                                                                pady=(12, 6))
        self.profile = option_menu(form, [p.label for p in nmap.PROFILES.values()], width=330,
                                   command=lambda _: self._describe())
        self.profile.grid(row=0, column=2, padx=4, pady=(12, 6))
        self.start_button = primary_button(form, "Start Scan", self.toggle, width=110)
        self.start_button.grid(row=0, column=3, padx=(4, 14), pady=(12, 6))
        self.authorized = ctk.BooleanVar(master=self, value=False)
        ctk.CTkCheckBox(form, text="I am authorized to scan these targets", variable=self.authorized,
                        font=t.font(12), text_color=t.TEXT, fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER,
                        border_color=t.BORDER_STRONG, checkbox_width=18, checkbox_height=18,
                        border_width=2, corner_radius=4).grid(row=1, column=0, columnspan=2, sticky="w", padx=14, pady=2)
        self.description = WrapLabel(form, "", size=11, color=t.MUTED)
        self.description.grid(row=1, column=2, columnspan=2, sticky="ew", padx=4)
        self.progress = Progress(form)
        self.progress.grid(row=2, column=0, columnspan=4, sticky="ew", padx=14, pady=(6, 0))
        self.status = WrapLabel(form, "Ready.", size=11, color=t.MUTED)
        self.status.grid(row=3, column=0, columnspan=4, sticky="ew", padx=14, pady=(2, 8))

        results = self.results = Card(self)
        results.grid(row=3, column=0, sticky="nsew", padx=24, pady=(0, 16))
        self.grid_rowconfigure(3, weight=1)
        results.grid_columnconfigure(0, weight=1)
        results.grid_rowconfigure(0, weight=3)
        style_table(self)
        self.table = ttk.Treeview(results, style="NetGit.Treeview", columns=[c[0] for c in COLUMNS],
                                  selectmode="browse", height=5)
        scale = ctk.ScalingTracker.get_widget_scaling(self)
        self.table.heading("#0", text="Host / Port", anchor="w")
        self.table.column("#0", width=round(230 * scale), stretch=False)
        for key, label, width in COLUMNS:
            self.table.heading(key, text=label, anchor="w")
            self.table.column(key, width=round(width * scale), stretch=key == "details")
        self.table.tag_configure("host", background=t.BG)
        self.table.tag_configure("vulnerable", foreground=t.FAIL[1], background=t.FAIL[0])
        self.table.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=(8, 4))
        bar = ctk.CTkScrollbar(results, command=self.table.yview, width=14,
                               button_color=t.BORDER_STRONG, button_hover_color=t.MUTED)
        bar.grid(row=0, column=1, sticky="ns", pady=(8, 4), padx=(0, 4))
        self.table.configure(yscrollcommand=bar.set)
        self.table.bind("<<TreeviewSelect>>", self._selected)
        self.detail = textbox(results, height=76)
        self.detail.grid(row=1, column=0, columnspan=2, sticky="ew", padx=10, pady=4)
        set_text(self.detail, "Select a row to see script output and details.")
        actions = ctk.CTkFrame(results, fg_color="transparent")
        actions.grid(row=2, column=0, columnspan=2, sticky="e", padx=10, pady=(0, 10))
        self.anonymize = ctk.BooleanVar(master=self, value=True)
        ctk.CTkCheckBox(actions, text="Anonymize exports", variable=self.anonymize, font=t.font(12),
                        text_color=t.TEXT, fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER,
                        border_color=t.BORDER_STRONG, checkbox_width=18, checkbox_height=18,
                        border_width=2, corner_radius=4).pack(side="left", padx=(4, 10))
        self.copy_button = secondary_button(actions, "Copy Table (CSV)", self.copy_csv, width=140)
        self.copy_button.pack(side="left", padx=4)
        self.save_button = secondary_button(actions, "Save CSV\u2026", self.save_csv)
        self.save_button.pack(side="left", padx=4)
        self._describe()
        self.detect()
        self._enable_export()

    # -- helpers
    def selected_profile(self) -> nmap.Profile:
        return next(p for p in nmap.PROFILES.values() if p.label == self.profile.get())

    def _describe(self):
        profile = self.selected_profile()
        self.description.configure(text=profile.description,
                                   text_color=t.WARN[1] if profile.intrusive else t.MUTED)

    def _say(self, text, color=t.MUTED):
        self.status.configure(text=text, text_color=color)

    def _clipboard(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self._say("Copied to the clipboard.", t.PASS[1])

    def _enable_export(self):
        state = "normal" if self.hosts else "disabled"
        self.copy_button.configure(state=state)
        self.save_button.configure(state=state)

    def _show_results(self):
        """Without Nmap and without earlier results, an empty table only crowds out the install guide."""
        if self.nmap_path or self.hosts:
            self.results.grid()
        else:
            self.results.grid_remove()

    def detect(self):
        self.nmap_path = self.finder()
        if self.nmap_path:
            self.guide.grid_remove()
            self._say(f"Nmap found: {self.nmap_path}")
        else:
            self.guide.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 8))
            self._say("Install Nmap to enable scanning.", t.WARN[1])
        self.start_button.configure(state="normal" if self.nmap_path else "disabled")
        self._show_results()

    def on_show(self):
        if not self.job and not self.nmap_path:
            self.detect()
        if not self.target.get() and self.app.subnet:
            self.use_subnet()

    def use_subnet(self):
        if not self.app.subnet:
            self._say("The local subnet is not known yet.", t.WARN[1])
            return
        self.target.delete(0, "end")
        self.target.insert(0, self.app.subnet)

    # -- scanning
    def toggle(self):
        if self.job:
            self.job.cancel()
            self._say("Stopping\u2026")
        else:
            self.start()

    def start(self):
        if not self.nmap_path:
            return
        try:
            targets = nmap.parse_targets(self.target.get())
        except ValueError as exc:
            self._say(str(exc), t.FAIL[1])
            return
        if not self.authorized.get():
            self._say("Confirm that you are authorized to scan these targets.", t.FAIL[1])
            return
        profile = self.selected_profile()
        warnings = []
        if profile.intrusive:
            warnings.append(profile.description)
        if nmap.has_public_target(targets):
            warnings.append("A target is a host name or a public address, possibly outside your network.")
        if warnings and not self.confirm("Confirm scan", "\n\n".join(warnings) + "\n\nContinue?", parent=self):
            return
        self._clear()
        job = self.job = nmap.NmapScan(self.nmap_path, profile, targets)
        self._started = time.monotonic()
        self.start_button.configure(text="Stop")
        self.progress.set(0)
        self._say("Starting Nmap\u2026")

        def work():
            outcome = job.run(lambda task, pct: self.app.post("nmap", job, "progress", (task, pct)))
            self.app.post("nmap", job, "done", outcome)
        threading.Thread(target=work, daemon=True).start()

    def event(self, job, kind, value):
        if job is not self.job:
            return
        if kind == "progress":
            task, percent = value
            self.progress.set(percent / 100)
            self._say(f"{task}: {percent:.0f}%  \u00b7  {time.monotonic() - self._started:.0f} s elapsed")
            return
        self.job = None
        self.start_button.configure(text="Start Scan")
        self.show_outcome(value)

    def _clear(self):
        self.hosts, self.details = [], {}
        self.table.delete(*self.table.get_children())
        set_text(self.detail, "Select a row to see script output and details.")
        self._enable_export()

    def show_outcome(self, outcome):
        self._clear()
        self.hosts = outcome.hosts
        for host in outcome.hosts:
            name = f"{host.address}  {host.hostname}".strip()
            extra = " \u00b7 ".join(v for v in (host.os_guess, host.vendor, host.mac) if v)
            row = self.table.insert("", "end", text=name, values=(host.state, "", extra), open=True,
                                    tags=("vulnerable" if host.vulnerable else "host",))
            self.details[row] = self._detail_text(f"{name}\n{extra}", host.scripts)
            for port in host.ports:
                child = self.table.insert(row, "end", text=f"{port.number}/{port.protocol}",
                                          values=(port.state, port.service, port.version),
                                          tags=("vulnerable",) if port.vulnerable else ())
                self.details[child] = self._detail_text(
                    f"{host.address} {port.number}/{port.protocol} {port.service} {port.version}", port.scripts)
        self._enable_export()
        self._show_results()
        if outcome.cancelled:
            self._say("Scan stopped.", t.WARN[1])
        elif outcome.error:
            self._say(outcome.error, t.FAIL[1])
        else:
            self.progress.set(1)
            note = "" if outcome.hosts else " No live hosts answered."
            self._say(f"{nmap.summarize(outcome.hosts)}{note}  ({outcome.duration_s} s)  \u00b7  {outcome.command}",
                      t.TEXT_2)
        if outcome.warnings:
            set_text(self.detail, "Nmap messages:\n" + outcome.warnings)

    @staticmethod
    def _detail_text(head, scripts):
        body = "\n\n".join(f"[{name}]\n{output}" for name, output in scripts)
        return f"{head.strip()}\n\n{body}".strip()

    def _selected(self, _event=None):
        chosen = self.table.selection()
        if chosen:
            set_text(self.detail, self.details.get(chosen[0], ""))

    def copy_csv(self):
        self._clipboard(nmap.to_csv(self.hosts, self.anonymize.get()))

    def save_csv(self):
        path = filedialog.asksaveasfilename(parent=self, defaultextension=".csv",
                                            initialfile="netgit-nmap.csv", filetypes=[("CSV", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8-sig", newline="") as handle:
                handle.write(nmap.to_csv(self.hosts, self.anonymize.get()))
        except OSError as exc:
            self._say(f"Could not save: {exc}", t.FAIL[1])
            return
        self._say(f"Saved to {path}", t.PASS[1])

    def shutdown(self):
        if self.job:
            self.job.cancel()
