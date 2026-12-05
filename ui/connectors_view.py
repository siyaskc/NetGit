"""API Connectors page: threat lookups, chat alerts and cloud sync."""
from __future__ import annotations

import threading
from tkinter import messagebox

import customtkinter as ctk

from core import connectors as c
from core.export import build_payload

from . import theme as t
from .blocks import NoticeBlock, ResultBlock, SectionBlock
from .feed import Feed
from .views.base import View
from .widgets import Card, WrapLabel, entry, primary_button, secondary_button, set_text, textbox

TABS = ("Threat Intel", "Alerts", "Cloud Sync")
SAVED = "Saved (encrypted). Type to replace."


def check(master, text, variable, command):
    return ctk.CTkCheckBox(master, text=text, variable=variable, command=command, font=t.font(12),
                           text_color=t.TEXT, fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER,
                           border_color=t.BORDER_STRONG, checkbox_width=18, checkbox_height=18,
                           border_width=2, corner_radius=4)


class ConnectorsView(View):
    title = "API Connectors"
    subtitle = "Optional integrations. Nothing is sent anywhere until you set one up and use it."

    def __init__(self, master, app):
        super().__init__(master, app)
        self.store: c.ConfigStore = app.store
        self.confirm = messagebox.askyesno
        self.limiter = c.RateLimiter(4, 60)          # VirusTotal public quota
        self.cancel: threading.Event | None = None   # set while a threat check runs
        self.busy: set[str] = set()
        self.result_blocks: list[ResultBlock] = []
        self.entries: dict[str, ctk.CTkEntry] = {}
        self.status: dict[str, WrapLabel] = {}
        self.toggles: dict[str, ctk.BooleanVar] = {}

        self.tabs = ctk.CTkSegmentedButton(
            self, values=list(TABS), command=self.select, font=t.font(12, True), height=32,
            fg_color=t.SUBTLE, selected_color=t.ACCENT, selected_hover_color=t.ACCENT_HOVER,
            unselected_color=t.SUBTLE, unselected_hover_color=t.BORDER, text_color=t.TEXT)
        for button in self.tabs._buttons_dict.values():
            button.configure(width=110)
        self.tabs.grid(row=1, column=0, sticky="w", padx=24, pady=(0, 8))
        self.grid_rowconfigure(2, weight=1)
        self.pages = {}
        for name, builder in zip(TABS, (self._threats, self._alerts, self._sync)):
            page = ctk.CTkFrame(self, fg_color=t.BG, corner_radius=0)
            page.grid(row=2, column=0, sticky="nsew")
            page.grid_columnconfigure(0, weight=1)
            builder(page)
            self.pages[name] = page
        self.select(TABS[0])
        if self.store.warning:
            self.say("threats", self.store.warning, t.WARN[1])
        elif not self.store.can_store:
            self.say("threats", "Keys can only be saved on Windows (DPAPI encryption).", t.WARN[1])
        self.refresh()

    # -- layout
    def _card(self, page, row, title, text):
        card = Card(page)
        card.grid(row=row, column=0, sticky="ew", padx=24, pady=(0, 8))
        card.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(card, text=title, font=t.font(14, True), text_color=t.TEXT, height=20).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=16, pady=(12, 0))
        WrapLabel(card, text, size=11, color=t.MUTED).grid(row=1, column=0, columnspan=2, sticky="ew", padx=16,
                                                           pady=(0, 4))
        return card

    def _field(self, card, row, name, label, placeholder, secret=True):
        ctk.CTkLabel(card, text=label, font=t.font(12, True), text_color=t.TEXT_2, anchor="w", width=130).grid(
            row=row, column=0, sticky="w", padx=(16, 8), pady=3)
        box = entry(card, placeholder, 300)
        if secret:
            box.configure(show="•")
        box.placeholder = placeholder
        box.grid(row=row, column=1, sticky="ew", padx=(0, 16), pady=3)
        self.entries[name] = box

    def _toggle(self, card, row, name, label):
        variable = ctk.BooleanVar(master=self, value=self.store.setting(name))
        self.toggles[name] = variable
        check(card, label, variable, lambda: self._set(name)).grid(row=row, column=0, columnspan=2,
                                                                   sticky="w", padx=16, pady=3)

    def _bar(self, card, row, section):
        bar = ctk.CTkFrame(card, fg_color="transparent")
        bar.grid(row=row, column=0, columnspan=2, sticky="w", padx=12, pady=(6, 2))
        self.status[section] = WrapLabel(card, "", size=11, color=t.MUTED)
        self.status[section].grid(row=row + 1, column=0, columnspan=2, sticky="ew", padx=16, pady=(0, 8))
        return bar

    def _threats(self, page):
        card = self._card(page, 0, "Threat intelligence",
                          "Checks the public IP addresses this PC is connected to. VirusTotal's free public API "
                          "is limited to 4 lookups a minute and its terms exclude commercial or business use.")
        self._field(card, 2, "abuseipdb_key", "AbuseIPDB key", "Paste your AbuseIPDB API key")
        self._field(card, 3, "virustotal_key", "VirusTotal key", "Paste your VirusTotal API key")
        bar = self._bar(card, 4, "threats")
        self.check_button = primary_button(bar, "Check Active Connections", self.toggle_check, width=200)
        self.check_button.pack(side="left", padx=4)
        secondary_button(bar, "Save Keys", self.save_threats, width=96).pack(side="left", padx=4)
        secondary_button(bar, "Remove Keys", lambda: self.remove("threats", "abuseipdb_key", "virustotal_key"),
                         width=112).pack(side="left", padx=4)
        page.grid_rowconfigure(1, weight=1)
        self.list = Feed(page)
        self.list.grid(row=1, column=0, sticky="nsew", pady=(0, 6))
        self.list.set_blocks([NoticeBlock("Results appear here. A clean result means no reports were found, "
                                          "not that an address is proven safe.")])

    def _alerts(self, page):
        card = self._card(page, 0, "Slack / Microsoft Teams alerts",
                          "Paste a Slack incoming webhook, or a Teams Workflows webhook (“Send webhook alerts "
                          "to a channel”). Anyone with the URL can post to the channel.")
        self._field(card, 2, "webhook_url", "Webhook URL", "https://hooks.slack.com/services/…")
        self._toggle(card, 3, "alert_auto", "Send an alert automatically when a scan has failed checks")
        self._toggle(card, 4, "alert_anonymize", "Hide host names, user names and addresses in alerts")
        bar = self._bar(card, 5, "alerts")
        primary_button(bar, "Save Webhook", self.save_webhook, width=120).pack(side="left", padx=4)
        self.test_alert_button = secondary_button(bar, "Send Test Message", self.test_alert, width=150)
        self.send_alert_button = secondary_button(bar, "Send Last Scan", self.send_alert, width=130)
        remove = secondary_button(bar, "Remove", lambda: self.remove("alerts", "webhook_url"), width=84)
        for button in (self.test_alert_button, self.send_alert_button, remove):
            button.pack(side="left", padx=4)

    def _sync(self, page):
        scroll = ctk.CTkFrame(page, fg_color=t.BG, corner_radius=0)
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(0, weight=1)
        scroll.grid_rowconfigure(1, weight=1)
        card = self._card(scroll, 0, "Supabase cloud sync (optional)",
                          "Uploads scan reports to your own project. Use the publishable or legacy anon key; "
                          "secret and service_role keys are refused.")
        self._field(card, 2, "supabase_url", "Project URL", "https://abcd1234.supabase.co", secret=False)
        self._field(card, 3, "supabase_key", "Publishable / anon key", "Paste the public key")
        self._toggle(card, 4, "sync_auto", "Upload every completed scan automatically")
        self._toggle(card, 5, "sync_anonymize", "Anonymize reports before upload")
        bar = self._bar(card, 6, "sync")
        primary_button(bar, "Save", self.save_sync, width=80).pack(side="left", padx=4)
        self.test_sync_button = secondary_button(bar, "Send Test Row", self.test_sync, width=126)
        self.send_sync_button = secondary_button(bar, "Sync Last Scan", self.send_sync, width=130)
        remove = secondary_button(bar, "Remove", lambda: self.remove("sync", "supabase_key", url=True), width=84)
        copy = secondary_button(bar, "Copy Setup SQL", self.copy_sql, width=130)
        for button in (self.test_sync_button, self.send_sync_button, remove, copy):
            button.pack(side="left", padx=4)
        sql = textbox(scroll, height=60)
        sql.configure(wrap="none", fg_color=t.SURFACE)
        sql.grid(row=1, column=0, sticky="nsew", padx=24, pady=(0, 16))
        set_text(sql, "-- Run once in the Supabase SQL Editor (insert-only access)\n" + c.SUPABASE_SQL)

    def select(self, name):
        self.tabs.set(name)
        for key, button in self.tabs._buttons_dict.items():
            button.configure(text_color=t.SURFACE if key == name else t.TEXT)
        self.pages[name].tkraise()

    # -- state
    def say(self, section, text, color=t.MUTED):
        self.status[section].configure(text=text, text_color=color)

    def refresh(self):
        for name, box in self.entries.items():
            if name == "supabase_url":
                if not box.get() and self.store.setting(name):
                    box.insert(0, self.store.setting(name))
            else:
                box.configure(placeholder_text=SAVED if self.store.has(name) else box.placeholder)
        report = self.app.report is not None
        webhook = self.store.has("webhook_url")
        cloud = self.store.has("supabase_key") and bool(self.store.setting("supabase_url"))
        for button, ready in ((self.test_alert_button, webhook and "alerts" not in self.busy),
                              (self.send_alert_button, webhook and report and "alerts" not in self.busy),
                              (self.test_sync_button, cloud and "sync" not in self.busy),
                              (self.send_sync_button, cloud and report and "sync" not in self.busy)):
            button.configure(state="normal" if ready else "disabled")

    def on_show(self):
        self.refresh()

    def on_report(self):
        self.refresh()

    def _set(self, name):
        variable = self.toggles[name]
        section = "alerts" if name.startswith("alert") else "sync"
        try:
            self.store.update(settings={name: bool(variable.get())})
        except c.ConnectorError as exc:
            variable.set(self.store.setting(name))
            self.say(section, str(exc), t.FAIL[1])
            return
        self.say(section, "Preference saved.", t.PASS[1])

    def _save(self, section, secrets, settings=None):
        try:
            self.store.update(secrets, settings)
        except c.ConnectorError as exc:
            self.say(section, str(exc), t.FAIL[1])
            return False
        for name in secrets:
            self.entries[name].delete(0, "end")
        self.focus_set()
        self.refresh()
        self.say(section, "Saved. Keys are encrypted for your Windows account.", t.PASS[1])
        return True

    def _typed(self, name):
        return self.entries[name].get().strip()

    def save_threats(self):
        try:
            secrets = {name: c.validate_api_key(self._typed(name))
                       for name in ("abuseipdb_key", "virustotal_key") if self._typed(name)}
        except c.ConnectorError as exc:
            self.say("threats", str(exc), t.FAIL[1])
            return
        if not secrets:
            self.say("threats", "Type a key first.", t.WARN[1])
            return
        self._save("threats", secrets)

    def save_webhook(self):
        url = self._typed("webhook_url")
        if not url:
            self.say("alerts", "Paste a webhook URL first.", t.WARN[1])
            return
        try:
            c.webhook_kind(url)
        except c.ConnectorError as exc:
            self.say("alerts", str(exc), t.FAIL[1])
            return
        self._save("alerts", {"webhook_url": url})

    def save_sync(self):
        try:
            url = c.validate_supabase_url(self._typed("supabase_url"))
            key = self._typed("supabase_key")
            secrets = {"supabase_key": c.validate_supabase_key(key)} if key else {}
            if not key and not self.store.has("supabase_key"):
                raise c.ConnectorError("Paste the publishable or anon key.")
            # a saved key belongs to one project: never send it to a different address
            if not key and url != self.store.setting("supabase_url"):
                raise c.ConnectorError("The project URL changed, so paste that project's key too.")
        except c.ConnectorError as exc:
            self.say("sync", str(exc), t.FAIL[1])
            return
        if self._save("sync", secrets, {"supabase_url": url}):
            self.entries["supabase_url"].delete(0, "end")
            self.entries["supabase_url"].insert(0, url)

    def remove(self, section, *names, url=False):
        settings = {"supabase_url": ""} if url else {}
        settings.update({"alerts": {"alert_auto": False}, "sync": {"sync_auto": False}}.get(section, {}))
        try:
            self.store.update({name: "" for name in names}, settings)
        except c.ConnectorError as exc:
            self.say(section, str(exc), t.FAIL[1])
            return
        for name, variable in self.toggles.items():
            variable.set(self.store.setting(name))
        for name in (*names, *(("supabase_url",) if url else ())):
            self.entries[name].delete(0, "end")
        self.focus_set()
        self.refresh()
        self.say(section, "Removed from this PC.", t.PASS[1])

    def copy_sql(self):
        self.clipboard_clear()
        self.clipboard_append(c.SUPABASE_SQL)
        self.say("sync", "Setup SQL copied.", t.PASS[1])

    # -- background work
    def _background(self, section, kind, work):
        failure = "auto_error" if kind == "auto" else "error"

        def run():
            try:
                self.app.post("connector", section, kind, work())
            except c.ConnectorError as exc:
                self.app.post("connector", section, failure, str(exc))
            except Exception as exc:  # never leave the page stuck
                self.app.post("connector", section, failure, f"Unexpected error ({type(exc).__name__}).")
        threading.Thread(target=run, daemon=True).start()

    def _send(self, section, message, work):
        if section in self.busy:
            return
        self.busy.add(section)
        self.refresh()
        self.say(section, message)
        self._background(section, "sent", work)

    # alerts
    def _alert_work(self, report, analysis):
        anonymize = self.store.setting("alert_anonymize")

        def work():
            title, lines = c.alert_lines(report, analysis, anonymize)
            service = c.send_webhook(self.app.http, self.store.secret("webhook_url"), title, lines)
            return f"Alert sent to {service}."
        return work

    def test_alert(self):
        def work():
            service = c.send_webhook(self.app.http, self.store.secret("webhook_url"), "NetGit test message",
                                     ["Alerts from NetGit will appear in this channel."])
            return f"Test message accepted by {service}. Check the channel."
        self._send("alerts", "Sending…", work)

    def send_alert(self):
        if self.app.report:
            self._send("alerts", "Sending…", self._alert_work(self.app.report, self.app.analysis))

    # cloud
    def _sync_work(self, report=None, analysis=None):
        url, anonymize = self.store.setting("supabase_url"), self.store.setting("sync_anonymize")

        def work():
            row = c.supabase_row(build_payload(report, analysis, anonymize)) if report else c.test_row()
            c.supabase_insert(self.app.http, url, self.store.secret("supabase_key"), row)
            return "Report uploaded to Supabase." if report else "Test row inserted into Supabase."
        return work

    def test_sync(self):
        self._send("sync", "Sending…", self._sync_work())

    def send_sync(self):
        if self.app.report:
            self._send("sync", "Uploading…", self._sync_work(self.app.report, self.app.analysis))

    def scan_completed(self, report, analysis):
        """Automatic alert and upload, only if the engineer switched them on."""
        if (self.store.setting("alert_auto") and self.store.has("webhook_url") and c.is_critical(report)):
            self._background("alerts", "auto", self._alert_work(report, analysis))
        if (self.store.setting("sync_auto") and self.store.has("supabase_key")
                and self.store.setting("supabase_url") and not report.cancelled):
            self._background("sync", "auto", self._sync_work(report, analysis))

    # threat check
    def toggle_check(self):
        if self.cancel:
            self.cancel.set()
            self.say("threats", "Stopping…")
            return
        if not (self.store.has("abuseipdb_key") or self.store.has("virustotal_key")):
            self.say("threats", "Save an AbuseIPDB or VirusTotal API key first.", t.WARN[1])
            return
        self.cancel = threading.Event()
        self.check_button.configure(text="Stop")
        self.say("threats", "Reading active connections…")
        self._background("threats", "peers", lambda: c.collect_peers(self.app.runner))

    def _finish_check(self, message, color=t.MUTED):
        self.cancel = None
        self.check_button.configure(text="Check Active Connections")
        self.say("threats", message, color)

    def _check(self, peers):
        if self.cancel is None or self.cancel.is_set():
            self._finish_check("Stopped.", t.WARN[1])
            return
        if not peers:
            self._show([], "No public IP addresses are connected right now.")
            self._finish_check("Nothing to check.")
            return
        count = min(len(peers), c.MAX_LOOKUPS)
        services = [label for name, label in (("abuseipdb_key", "AbuseIPDB"), ("virustotal_key", "VirusTotal"))
                    if self.store.has(name)]
        extra = f" ({len(peers)} found; the {count} busiest are checked.)" if len(peers) > count else ""
        if not self.confirm("Send addresses for checking?",
                            f"{count} public IP address(es) will be sent to {' and '.join(services)}.{extra}\n\n"
                            "Continue?", parent=self):
            self._finish_check("Nothing was sent.")
            return
        cancel = self.cancel

        def work():
            return c.check_peers(
                self.app.http, peers, self.store.secret("abuseipdb_key"), self.store.secret("virustotal_key"),
                self.limiter, cancel, lambda text: self.app.post("connector", "threats", "progress", text))
        self._background("threats", "results", work)

    def _show(self, results, notice=""):
        self.result_blocks = [ResultBlock(r, r.status.value in ("FAIL", "WARN"), "Copy Command",
                                          footer="Reputation data from third-party services") for r in results]
        self.list.set_blocks([SectionBlock("Connected public addresses"), *self.result_blocks]
                             if results else [NoticeBlock(notice)])

    def event(self, section, kind, value):
        if kind == "progress":
            if self.cancel:
                self.say(section, value)
        elif kind == "peers":
            self._check(value)
        elif kind == "results":
            self._show(value)
            flagged = sum(r.status.value in ("FAIL", "WARN") for r in value)
            unchecked = sum(r.status.value in ("SKIP", "INFO") for r in value)
            text = f"{len(value)} address(es): {flagged} flagged, {unchecked} not fully checked."
            self._finish_check(text, t.FAIL[1] if flagged else t.WARN[1] if unchecked else t.PASS[1])
        elif kind == "auto":
            self.say(section, value, t.PASS[1])
            self.app.views["scan"].note(value)
        elif kind == "sent":
            self.busy.discard(section)
            self.refresh()
            self.say(section, value, t.PASS[1])
        elif kind == "auto_error":
            self.say(section, value, t.FAIL[1])
            label = "Alert" if section == "alerts" else "Cloud sync"
            self.app.views["scan"].note(f"{label} failed: {value}", failed=True)
        elif section == "threats":
            self._finish_check(value, t.FAIL[1])
        else:
            self.busy.discard(section)
            self.refresh()
            self.say(section, value, t.FAIL[1])

    def shutdown(self):
        if self.cancel:
            self.cancel.set()
