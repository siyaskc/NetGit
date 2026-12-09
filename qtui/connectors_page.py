"""API Connectors page: threat lookups, chat alerts and cloud sync."""
from __future__ import annotations

import threading

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton,
                               QScrollArea, QStackedWidget, QVBoxLayout, QWidget, QFrame)

from core import connectors as c
from core.export import build_payload

from . import theme as t
from .assistant_page import segmented
from .export_page import preview_box
from .glass import GlassCard
from .page_base import Page
from .results import ResultCard, SectionLabel, wrap_label
from .scan_page import ResultsList
from .widgets import primary, set_clipboard

TABS = ("Threat Intel", "Alerts", "Cloud Sync")
SAVED = "Saved (encrypted). Type to replace."


class ConnectorsPage(Page):
    title = "API Connectors"
    subtitle = "Optional integrations. No connector sends anything until you set it up and use it."

    def __init__(self, app, key=""):
        super().__init__(app, key)
        self.store: c.ConfigStore = app.store
        self.confirm = lambda title, text: QMessageBox.question(self, title, text) == QMessageBox.StandardButton.Yes
        self.limiter = c.RateLimiter(4, 60)            # VirusTotal public quota
        self.cancel: threading.Event | None = None     # set while a threat check runs
        self.busy: set[str] = set()
        self.cards: list[ResultCard] = []
        self.entries: dict[str, QLineEdit] = {}
        self.hints: dict[str, str] = {}
        self.status: dict[str, QLabel] = {}
        self.toggles: dict[str, QCheckBox] = {}

        tabs, self.tab_buttons = segmented(TABS, self.select)
        self.root.addWidget(tabs)
        self.stack = QStackedWidget()
        self.stack.addWidget(self._threats())
        self.stack.addWidget(self._alerts())
        self.stack.addWidget(self._sync())
        self.root.addWidget(self.stack, 1)
        self.select(TABS[0])
        if self.store.warning:
            self.say("threats", self.store.warning, t.WARN[1])
        elif not self.store.can_store:
            self.say("threats", "Keys cannot be saved on this system, so connectors are unavailable.", t.WARN[1])
        self.refresh()

    # -- layout
    def _card(self, title: str, text: str):
        card = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        grid = QGridLayout(card)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setColumnStretch(1, 1)
        head = QLabel(title)
        head.setFont(t.font(11, bold=True))
        grid.addWidget(head, 0, 0, 1, 2)
        grid.addWidget(wrap_label(text, 9, t.MUTED), 1, 0, 1, 2)
        return card, grid

    def _field(self, grid, row, name, label, hint, secret=True) -> None:
        cap = QLabel(label)
        cap.setFont(t.font(9.5, bold=True))
        cap.setStyleSheet(f"color:{t.TEXT_2}")
        box = QLineEdit()
        box.setPlaceholderText(hint)
        if secret:
            box.setEchoMode(QLineEdit.EchoMode.Password)
        grid.addWidget(cap, row, 0)
        grid.addWidget(box, row, 1)
        self.entries[name] = box
        self.hints[name] = hint

    def _toggle(self, grid, row, name, label) -> None:
        box = QCheckBox(label)
        box.setCursor(Qt.CursorShape.PointingHandCursor)
        box.setChecked(bool(self.store.setting(name)))
        box.clicked.connect(lambda _=False, n=name: self._set(n))
        self.toggles[name] = box
        grid.addWidget(box, row, 0, 1, 2)

    def _bar(self, grid, row, section) -> QHBoxLayout:
        bar = QHBoxLayout()
        grid.addLayout(bar, row, 0, 1, 2)
        self.status[section] = wrap_label("", 9.5, t.MUTED)
        self.status[section].hide()
        grid.addWidget(self.status[section], row + 1, 0, 1, 2)
        return bar

    def _threats(self) -> QWidget:
        page = QWidget()
        col = QVBoxLayout(page)
        col.setContentsMargins(0, 0, 0, 0)
        card, grid = self._card("Threat intelligence",
                                "Checks the public IP addresses this PC is connected to. VirusTotal's free public API "
                                "is limited to 4 lookups a minute and its terms exclude commercial or business use.")
        self._field(grid, 2, "abuseipdb_key", "AbuseIPDB key", "Paste your AbuseIPDB API key")
        self._field(grid, 3, "virustotal_key", "VirusTotal key", "Paste your VirusTotal API key")
        bar = self._bar(grid, 4, "threats")
        self.check_button = primary(QPushButton("Check Active Connections"))
        self.check_button.clicked.connect(self.toggle_check)
        save = QPushButton("Save Keys")
        save.clicked.connect(self.save_threats)
        remove = QPushButton("Remove Keys")
        remove.clicked.connect(lambda: self.remove("threats", "abuseipdb_key", "virustotal_key"))
        for b in (self.check_button, save, remove):
            bar.addWidget(b)
        bar.addStretch()
        col.addWidget(card)
        self.list = ResultsList()
        col.addWidget(self.list, 1)
        self._show([], "Results appear here. A clean result means no reports were found, not that an address is "
                       "proven safe.")
        return page

    def _alerts(self) -> QWidget:
        page = QWidget()
        col = QVBoxLayout(page)
        col.setContentsMargins(0, 0, 0, 0)
        card, grid = self._card("Slack / Microsoft Teams alerts",
                                "Paste a Slack incoming webhook, or a Teams Workflows webhook (“Send webhook "
                                "alerts to a channel”). Anyone with the URL can post to the channel.")
        self._field(grid, 2, "webhook_url", "Webhook URL", "https://hooks.slack.com/services/…")
        self._toggle(grid, 3, "alert_auto", "Send an alert automatically when a scan has failed checks")
        self._toggle(grid, 4, "alert_anonymize", "Hide host names, user names and addresses in alerts")
        bar = self._bar(grid, 5, "alerts")
        save = primary(QPushButton("Save Webhook"))
        save.clicked.connect(self.save_webhook)
        self.test_alert_button = QPushButton("Send Test Message")
        self.test_alert_button.clicked.connect(self.test_alert)
        self.send_alert_button = QPushButton("Send Last Scan")
        self.send_alert_button.clicked.connect(self.send_alert)
        remove = QPushButton("Remove")
        remove.clicked.connect(lambda: self.remove("alerts", "webhook_url"))
        for b in (save, self.test_alert_button, self.send_alert_button, remove):
            bar.addWidget(b)
        bar.addStretch()
        col.addWidget(card)
        col.addStretch()
        return page

    def _sync(self) -> QWidget:
        page = QWidget()
        col = QVBoxLayout(page)
        col.setContentsMargins(0, 0, 0, 0)
        card, grid = self._card("Supabase cloud sync (optional)",
                                "Uploads scan reports to your own project. Use the publishable or legacy anon key; "
                                "secret and service_role keys are refused.")
        self._field(grid, 2, "supabase_url", "Project URL", "https://abcd1234.supabase.co", secret=False)
        self._field(grid, 3, "supabase_key", "Publishable / anon key", "Paste the public key")
        self._toggle(grid, 4, "sync_auto", "Upload every completed scan automatically")
        self._toggle(grid, 5, "sync_anonymize", "Anonymize reports before upload")
        bar = self._bar(grid, 6, "sync")
        save = primary(QPushButton("Save"))
        save.clicked.connect(self.save_sync)
        self.test_sync_button = QPushButton("Send Test Row")
        self.test_sync_button.clicked.connect(self.test_sync)
        self.send_sync_button = QPushButton("Sync Last Scan")
        self.send_sync_button.clicked.connect(self.send_sync)
        remove = QPushButton("Remove")
        remove.clicked.connect(lambda: self.remove("sync", "supabase_key", url=True))
        copy = QPushButton("Copy Setup SQL")
        copy.clicked.connect(self.copy_sql)
        for b in (save, self.test_sync_button, self.send_sync_button, remove, copy):
            bar.addWidget(b)
        bar.addStretch()
        col.addWidget(card)
        sql = preview_box()
        sql.setPlainText("-- Run once in the Supabase SQL Editor (insert-only access)\n" + c.SUPABASE_SQL)
        col.addWidget(sql, 1)
        return page

    def select(self, name: str) -> None:
        for key, b in self.tab_buttons.items():
            b.setChecked(key == name)
        self.stack.setCurrentIndex(TABS.index(name))

    # -- state
    def say(self, section: str, text: str, color: str = t.MUTED) -> None:
        label = self.status[section]
        label.setText(text)
        label.setStyleSheet(f"color:{color}; border:none; background:transparent;")
        label.show()

    def refresh(self) -> None:
        for name, box in self.entries.items():
            if name == "supabase_url":
                if not box.text() and self.store.setting(name):
                    box.setText(self.store.setting(name))
            else:
                box.setPlaceholderText(SAVED if self.store.has(name) else self.hints[name])
        report = self.app.report is not None
        webhook = self.store.has("webhook_url")
        cloud = self.store.has("supabase_key") and bool(self.store.setting("supabase_url"))
        for button, ready in ((self.test_alert_button, webhook and "alerts" not in self.busy),
                              (self.send_alert_button, webhook and report and "alerts" not in self.busy),
                              (self.test_sync_button, cloud and "sync" not in self.busy),
                              (self.send_sync_button, cloud and report and "sync" not in self.busy)):
            button.setEnabled(bool(ready))

    def on_show(self) -> None:
        self.refresh()

    def on_report(self) -> None:
        self.refresh()

    def _set(self, name: str) -> None:
        box = self.toggles[name]
        section = "alerts" if name.startswith("alert") else "sync"
        try:
            self.store.update(settings={name: box.isChecked()})
        except c.ConnectorError as exc:
            box.setChecked(bool(self.store.setting(name)))
            self.say(section, str(exc), t.FAIL[1])
            return
        self.say(section, "Preference saved.", t.PASS[1])

    def _save(self, section, secrets, settings=None) -> bool:
        try:
            self.store.update(secrets, settings)
        except c.ConnectorError as exc:
            self.say(section, str(exc), t.FAIL[1])
            return False
        for name in secrets:
            self.entries[name].clear()
        self.refresh()
        self.say(section, "Saved. Keys are encrypted for your account.", t.PASS[1])
        return True

    def _typed(self, name: str) -> str:
        return self.entries[name].text().strip()

    def save_threats(self) -> None:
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

    def save_webhook(self) -> None:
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

    def save_sync(self) -> None:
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
            self.entries["supabase_url"].setText(url)

    def remove(self, section: str, *names, url: bool = False) -> None:
        settings = {"supabase_url": ""} if url else {}
        settings.update({"alerts": {"alert_auto": False}, "sync": {"sync_auto": False}}.get(section, {}))
        try:
            self.store.update({name: "" for name in names}, settings)
        except c.ConnectorError as exc:
            self.say(section, str(exc), t.FAIL[1])
            return
        for name, box in self.toggles.items():
            box.setChecked(bool(self.store.setting(name)))
        for name in (*names, *(("supabase_url",) if url else ())):
            self.entries[name].clear()
        self.refresh()
        self.say(section, "Removed from this PC.", t.PASS[1])

    def copy_sql(self) -> None:
        set_clipboard(c.SUPABASE_SQL)
        self.say("sync", "Setup SQL copied.", t.PASS[1])

    # -- background work
    def _background(self, section: str, kind: str, work) -> None:
        failure = "auto_error" if kind == "auto" else "error"

        def run():
            try:
                self.app.post("connector", section, kind, work())
            except c.ConnectorError as exc:
                self.app.post("connector", section, failure, str(exc))
            except Exception as exc:         # never leave the page stuck
                self.app.post("connector", section, failure, f"Unexpected error ({type(exc).__name__}).")
        threading.Thread(target=run, daemon=True).start()

    def _send(self, section: str, message: str, work) -> None:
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

    def test_alert(self) -> None:
        def work():
            service = c.send_webhook(self.app.http, self.store.secret("webhook_url"), "NetGit test message",
                                     ["Alerts from NetGit will appear in this channel."])
            return f"Test message accepted by {service}. Check the channel."
        self._send("alerts", "Sending…", work)

    def send_alert(self) -> None:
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

    def test_sync(self) -> None:
        self._send("sync", "Sending…", self._sync_work())

    def send_sync(self) -> None:
        if self.app.report:
            self._send("sync", "Uploading…", self._sync_work(self.app.report, self.app.analysis))

    def scan_completed(self, report, analysis) -> None:
        """Automatic alert and upload, only if the engineer switched them on."""
        if self.store.setting("alert_auto") and self.store.has("webhook_url") and c.is_critical(report):
            self._background("alerts", "auto", self._alert_work(report, analysis))
        if (self.store.setting("sync_auto") and self.store.has("supabase_key")
                and self.store.setting("supabase_url") and not report.cancelled):
            self._background("sync", "auto", self._sync_work(report, analysis))

    # threat check
    def toggle_check(self) -> None:
        if self.cancel:
            self.cancel.set()
            self.say("threats", "Stopping…")
            return
        if not (self.store.has("abuseipdb_key") or self.store.has("virustotal_key")):
            self.say("threats", "Save an AbuseIPDB or VirusTotal API key first.", t.WARN[1])
            return
        self.cancel = threading.Event()
        self.check_button.setText("Stop")
        self.say("threats", "Reading active connections…")
        self._background("threats", "peers", lambda: c.collect_peers(self.app.runner))

    def _finish_check(self, message: str, color: str = t.MUTED) -> None:
        self.cancel = None
        self.check_button.setText("Check Active Connections")
        self.say("threats", message, color)

    def _check(self, peers) -> None:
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
                            "Continue?"):
            self._finish_check("Nothing was sent.")
            return
        cancel = self.cancel

        def work():
            return c.check_peers(
                self.app.http, peers, self.store.secret("abuseipdb_key"), self.store.secret("virustotal_key"),
                self.limiter, cancel, lambda text: self.app.post("connector", "threats", "progress", text))
        self._background("threats", "results", work)

    def _show(self, results, notice: str = "") -> None:
        self.cards = [ResultCard(r, r.status.value in ("FAIL", "WARN"), "Copy Command",
                                 footer="Reputation data from third-party services") for r in results]
        if results:
            self.list.set_widgets([SectionLabel("Connected public addresses"), *self.cards])
        else:
            label = QLabel(notice)
            label.setWordWrap(True)
            label.setStyleSheet(f"color:{t.MUTED}; padding:28px;")
            self.list.set_widgets([label])

    def deliver(self, section, kind, value) -> None:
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
            self.app.pages["scan"].note(value)
        elif kind == "sent":
            self.busy.discard(section)
            self.refresh()
            self.say(section, value, t.PASS[1])
        elif kind == "auto_error":
            self.say(section, value, t.FAIL[1])
            label = "Alert" if section == "alerts" else "Cloud sync"
            self.app.pages["scan"].note(f"{label} failed: {value}", failed=True)
        elif section == "threats":
            self._finish_check(value, t.FAIL[1])
        else:
            self.busy.discard(section)
            self.refresh()
            self.say(section, value, t.FAIL[1])

    def shutdown(self) -> None:
        if self.cancel:
            self.cancel.set()
