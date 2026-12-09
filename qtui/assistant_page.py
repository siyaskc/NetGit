"""NetGit AI Assistant: ask about the latest scan. Offline by default; cloud AI is opt-in."""
from __future__ import annotations

import html
import itertools

from PySide6.QtCore import QEvent, Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
                               QMessageBox, QPushButton, QScrollArea, QStackedWidget, QTextEdit, QVBoxLayout, QWidget)

from core import ai_agent as ai
from core import connectors as c

from . import theme as t
from .bot import BotWidget
from .glass import GlassCard
from .page_base import Page
from .results import wrap_label
from .widgets import primary

TABS = ("Chat", "Cloud AI settings")
MODES = ("Offline agent", "Cloud AI")
SAVED = "Saved (encrypted). Type to replace."
KEY_HINT = "Paste your own API key"
WELCOME = ("Hi! I answer from your latest NetGit scan and a built-in networking knowledge base. In Offline mode "
           "everything stays on this PC. Run a scan from the Dashboard, then ask me what is wrong, why the "
           "network is slow, how to fix it, or what a term means. I only explain: I never change settings or "
           "run commands.")
COLORS = {"you": t.ACCENT_HOVER, "bot": t.TEXT, "note": t.MUTED, "error": t.FAIL[1]}


def describe_masked(counts: dict) -> str:
    if not counts:
        return "nothing needed masking"
    names = {"PRIVATE-IP": "private IPs", "PUBLIC-IP": "public IPs", "APIPA-IP": "APIPA IPs", "IPV6": "IPv6",
             "MAC": "MAC addresses", "HOST": "host names", "HOSTNAME": "host names", "USER": "user names",
             "TOKEN": "tokens", "EMAIL": "e-mail addresses", "SERVER": "servers", "NETWORK": "network names",
             "SSID": "Wi-Fi names", "DOMAIN": "domains", "CREDENTIAL": "credentials", "WEBHOOK": "webhooks"}
    return "masked " + ", ".join(f"{n} {names.get(k, k.lower())}" for k, n in sorted(counts.items()))


def segmented(names, on_pick) -> tuple[QWidget, dict[str, QPushButton]]:
    holder = QWidget()
    row = QHBoxLayout(holder)
    row.setContentsMargins(0, 0, 0, 0)
    row.setSpacing(6)
    buttons = {}
    qss = t.segmented_qss(min_height=25, radius=13, padding="0 14px")
    for name in names:
        b = QPushButton(t.qt_text(name))
        b.setCheckable(True)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        b.setStyleSheet(qss)
        b.clicked.connect(lambda _=False, n=name: on_pick(n))
        row.addWidget(b)
        buttons[name] = b
    row.addStretch()
    return holder, buttons


class AssistantPage(Page):
    title = "AI Assistant"
    subtitle = "Ask about your network and the latest scan. Offline by default: nothing leaves this PC."

    def __init__(self, app, key=""):
        super().__init__(app, key)
        self.store: c.ConfigStore = app.store
        self.confirm = lambda title, text: QMessageBox.question(self, title, text) == QMessageBox.StandardButton.Yes
        self.offline = ai.OfflineAgent()
        self.cloud = ai.CloudAssistant(self.store, app.http)
        self.jobs = itertools.count(1)
        self.job = 0                  # id of the request whose answer is awaited; 0 when idle
        self.entries: dict[str, QLineEdit] = {}
        self.toggles: dict[str, QCheckBox] = {}
        self.mode_name = MODES[0]

        top = QHBoxLayout()
        tabs, self.tab_buttons = segmented(TABS, self.select)
        top.addWidget(tabs, 1)
        self.root.addLayout(top)
        self.stack = QStackedWidget()
        self.stack.addWidget(self._chat())
        self.stack.addWidget(self._settings())
        self.root.addWidget(self.stack, 1)
        self.select(TABS[0])
        self.note(WELCOME)
        if self.store.warning:
            self.note(self.store.warning)
        self.setMouseTracking(True)
        self.refresh()

    def mouseMoveEvent(self, event):
        if hasattr(self, "bot"):
            self.bot.look_at_global(event.globalPosition())
        super().mouseMoveEvent(event)

    # -- layout
    def _chat(self) -> QWidget:
        page = QWidget()
        col = QVBoxLayout(page)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(6)
        head = QHBoxLayout()
        head.addWidget(QLabel("Answer with"))
        modes, self.mode_buttons = segmented(MODES, self.set_mode)
        head.addWidget(modes)
        self.context = QLabel("")
        self.context.setStyleSheet(f"color:{t.MUTED}")
        head.addStretch()
        head.addWidget(self.context)
        col.addLayout(head)
        row = QHBoxLayout()
        card = GlassCard(radius=t.RADIUS, pad=10, elevation=6)
        inner = QVBoxLayout(card)
        inner.setContentsMargins(0, 0, 0, 0)
        self.transcript = QTextEdit()
        self.transcript.setReadOnly(True)
        self.transcript.setFrameShape(QFrame.Shape.NoFrame)
        self.transcript.setStyleSheet("QTextEdit { background: transparent; }")
        self.transcript.setMouseTracking(True)
        self.transcript.viewport().setMouseTracking(True)
        self.transcript.viewport().installEventFilter(self)
        inner.addWidget(self.transcript)
        row.addWidget(card, 1)
        side = QVBoxLayout()
        self.bot = BotWidget(128)
        self.bot.clicked.connect(lambda: self.input.setFocus())
        side.addWidget(self.bot, 0, Qt.AlignmentFlag.AlignHCenter)
        hello = QLabel("NetGit Bot")
        hello.setFont(t.font(9.5, bold=True))
        hello.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        sub = QLabel("Explains. Never changes\nanything on this PC.")
        sub.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        sub.setStyleSheet(f"color:{t.MUTED}")
        side.addWidget(hello)
        side.addWidget(sub)
        side.addStretch()
        row.addLayout(side)
        col.addLayout(row, 1)
        chips = QHBoxLayout()
        for text in ai.SUGGESTIONS[:4]:
            b = QPushButton(text)
            b.clicked.connect(lambda _=False, q=text: self.ask(q))
            chips.addWidget(b)
        chips.addStretch()
        col.addLayout(chips)
        bar = QHBoxLayout()
        self.input = QLineEdit()
        self.input.setPlaceholderText("Ask a question, e.g. why is my DNS failing?")
        self.input.returnPressed.connect(self.ask)
        self.send_button = primary(QPushButton("Send"))
        self.send_button.clicked.connect(lambda: self.ask())
        self.preview_button = QPushButton("Preview")
        self.preview_button.clicked.connect(self.preview)
        clear = QPushButton("Clear")
        clear.clicked.connect(self.clear)
        for w, s in ((self.input, 1), (self.send_button, 0), (self.preview_button, 0), (clear, 0)):
            bar.addWidget(w, s)
        col.addLayout(bar)
        return page

    def _settings(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        scroll.viewport().setAutoFillBackground(False)
        holder = QWidget()
        holder.setObjectName("holder")
        holder.setStyleSheet("QWidget#holder { background: transparent; }")
        col = QVBoxLayout(holder)
        notice = GlassCard(radius=t.RADIUS, pad=12, fill_top=t.WARN[0], fill_bottom=t.WARN[0], elevation=6)
        n = QVBoxLayout(notice)
        n.setContentsMargins(0, 0, 0, 0)
        head = QLabel("Privacy notice")
        head.setFont(t.font(11, bold=True))
        head.setStyleSheet(f"color:{t.WARN[1]}")
        n.addWidget(head)
        n.addWidget(wrap_label(ai.PRIVACY_NOTICE, 9.5, t.TEXT_2))
        col.addWidget(notice)
        card = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        grid = QGridLayout(card)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setColumnStretch(1, 1)
        title = QLabel("Cloud AI connector (optional)")
        title.setFont(t.font(11, bold=True))
        grid.addWidget(title, 0, 0, 1, 2)
        self.provider = QComboBox()
        self.provider.addItems([p["label"] for p in ai.PROVIDERS.values()])
        self.provider.activated.connect(lambda _i: self._provider_changed(self.provider.currentText()))
        self._row(grid, 1, "Provider", self.provider)
        self.entries["ai_model"] = QLineEdit()
        self.entries["ai_model"].setPlaceholderText("Model name")
        self._row(grid, 2, "Model", self.entries["ai_model"])
        self.entries["ai_endpoint"] = QLineEdit()
        self.entries["ai_endpoint"].setPlaceholderText("https://api.openai.com/v1")
        self._row(grid, 3, "Endpoint", self.entries["ai_endpoint"])
        key = QLineEdit()
        key.setEchoMode(QLineEdit.EchoMode.Password)
        key.setPlaceholderText(KEY_HINT)
        self.entries["ai_key"] = key
        self._row(grid, 4, "API key", key)
        for row, (name, label) in enumerate((
                ("ai_notice_ack", "I have read the privacy notice above"),
                ("ai_cloud", "Enable Cloud AI (off by default)"),
                ("restore", "Show real values in answers (placeholders are swapped back on this PC only)")), 5):
            box = QCheckBox(label)
            box.setCursor(Qt.CursorShape.PointingHandCursor)
            box.setChecked(name == "restore")
            self.toggles[name] = box
            grid.addWidget(box, row, 0, 1, 2)
        bar = QHBoxLayout()
        save = primary(QPushButton("Save"))
        save.clicked.connect(self.save)
        remove = QPushButton("Remove Key and Disable")
        remove.clicked.connect(self.remove)
        bar.addWidget(save)
        bar.addWidget(remove)
        bar.addStretch()
        grid.addLayout(bar, 8, 0, 1, 2)
        self.status = wrap_label("", 9.5, t.MUTED)
        self.status.hide()
        grid.addWidget(self.status, 9, 0, 1, 2)
        grid.addWidget(wrap_label("Use your own key. Gemini keys come from Google AI Studio and have a free tier. For "
                                  "an OpenAI-compatible service enter its base URL; a local model such as Ollama "
                                  "(http://localhost:11434/v1) never leaves this PC. Model names change over time: "
                                  "use one your provider currently offers.", 9, t.MUTED), 10, 0, 1, 2)
        col.addWidget(card)
        col.addStretch()
        scroll.setWidget(holder)
        return scroll

    def eventFilter(self, watched, event):
        if event.type() == QEvent.Type.MouseMove and hasattr(self, "bot"):
            self.bot.look_at_global(event.globalPosition())
        return super().eventFilter(watched, event)

    @staticmethod
    def _row(grid, row, label, widget) -> None:
        cap = QLabel(label)
        cap.setFont(t.font(9.5, bold=True))
        cap.setStyleSheet(f"color:{t.TEXT_2}")
        grid.addWidget(cap, row, 0)
        grid.addWidget(widget, row, 1)

    # -- transcript
    def add(self, tag: str, text: str, label: str = "") -> None:
        parts = []
        if label:
            parts.append(f'<div style="color:{COLORS["you"] if tag == "you" else COLORS["note"]};font-weight:600">'
                         f"{html.escape(label)}</div>")
        body = html.escape(text.strip()).replace("\n", "<br>")
        parts.append(f'<div style="color:{COLORS[tag]}">{body}</div><div>&nbsp;</div>')
        self.transcript.append("".join(parts))
        bar = self.transcript.verticalScrollBar()
        bar.setValue(bar.maximum())

    def note(self, text: str) -> None:
        self.add("note", text)

    def clear(self) -> None:
        self.job = 0                     # a late cloud answer is dropped
        self.cloud.reset()
        self.transcript.clear()
        self._busy(False)
        self.note(WELCOME)

    def say(self, text: str, color: str = t.MUTED) -> None:
        self.status.setText(text)
        self.status.setStyleSheet(f"color:{color}; border:none; background:transparent;")
        self.status.show()

    # -- state
    def select(self, name: str) -> None:
        for key, b in self.tab_buttons.items():
            b.setChecked(key == name)
        self.stack.setCurrentIndex(TABS.index(name))

    def refresh(self) -> None:
        provider = self.store.setting("ai_provider")
        self.provider.setCurrentText(ai.PROVIDERS.get(provider, ai.PROVIDERS["gemini"])["label"])
        for name in ("ai_model", "ai_endpoint"):
            box = self.entries[name]
            if not box.text():
                box.setText(self.store.setting(name) or (
                    ai.PROVIDERS[provider][name.split("_")[1]] if provider in ai.PROVIDERS else ""))
        self.entries["ai_key"].setPlaceholderText(SAVED if self.store.has("ai_key") else KEY_HINT)
        self.toggles["ai_notice_ack"].setChecked(bool(self.store.setting("ai_notice_ack")))
        self.toggles["ai_cloud"].setChecked(bool(self.store.setting("ai_cloud")))
        self._provider_changed(self.provider.currentText(), keep=True)
        report, analysis = self.app.report, self.app.analysis
        if report is None:
            self.context.setText("No scan yet. Run one from the Dashboard.")
        else:
            self.context.setText(f"Using the scan from {report.started[11:16]}  ·  "
                                 f"verdict: {analysis.verdict if analysis else 'n/a'}")
        self.preview_button.setEnabled(self.mode_name == MODES[1])
        for key, b in self.mode_buttons.items():
            b.setChecked(key == self.mode_name)

    def on_show(self) -> None:
        self.refresh()

    def on_report(self) -> None:
        self.refresh()
        self.cloud.reset()               # new scan, new conversation: placeholders start again
        self.note("A new scan is loaded. Ask me about it.")

    def _busy(self, busy: bool) -> None:
        self.send_button.setEnabled(not busy)
        self.send_button.setText("Thinking…" if busy else "Send")

    def _provider_changed(self, label: str, keep: bool = False) -> None:
        key = next((k for k, p in ai.PROVIDERS.items() if p["label"] == label), "gemini")
        endpoint = self.entries["ai_endpoint"]
        if not keep:
            self.entries["ai_model"].setText(ai.PROVIDERS[key]["model"])
            endpoint.setText(ai.PROVIDERS[key]["endpoint"])
        endpoint.setEnabled(key == "openai")

    def _provider_key(self) -> str:
        return next((k for k, p in ai.PROVIDERS.items() if p["label"] == self.provider.currentText()), "gemini")

    # -- chatting
    def set_mode(self, name: str) -> None:
        if name == MODES[1]:
            reason = self.cloud.not_ready()
            if reason:
                self.mode_name = MODES[0]
                self.note(reason)
                self.select(TABS[1])
                self.say(reason, t.WARN[1])
                self.refresh()
                return
            self.note("Cloud AI is on. Your question and a masked scan summary will be sent to your provider "
                      "when you press Send. Use Preview to see exactly what would be sent.")
        else:
            self.note("Offline agent: nothing leaves this PC.")
        self.mode_name = name
        self.refresh()

    def ask(self, question: str | None = None) -> None:
        text = (question if isinstance(question, str) else self.input.text()).strip()
        if not text or self.job:
            return
        self.input.clear()
        self.add("you", text, "You")
        report, analysis = self.app.report, self.app.analysis
        if self.mode_name == MODES[0]:
            answer = self.offline.answer(text, report, analysis)
            self.add("bot", answer.text, "NetGit (offline)")
            return
        self.cloud.restore_values = self.toggles["restore"].isChecked()
        self.job = next(self.jobs)
        job = self.job
        self._busy(True)
        ai.run_async(lambda: self.cloud.ask(text, report, analysis),
                     lambda kind, value: self.app.post("ai", job, kind, value))

    def deliver(self, job, kind, value) -> None:
        """Delivered on the GUI thread by the app's bridge."""
        if job != self.job:
            return                       # cleared or superseded
        self.job = 0
        self._busy(False)
        if kind == "ok":
            self.add("bot", value.text, "NetGit (cloud AI)")
            self.add("note", f"Sent after masking: {describe_masked(value.redactions)}. "
                             "AI answers can be wrong: check before acting.")
        else:
            self.add("error", value, "Cloud AI problem")

    def preview(self) -> None:
        text = self.input.text().strip() or "(your question appears here)"
        self.add("note", "This is exactly what would be sent to the provider:\n\n"
                 + self.cloud.prepare(text, self.app.report, self.app.analysis))

    # -- settings
    def save(self) -> None:
        provider = self._provider_key()
        model = self.entries["ai_model"].text().strip()
        endpoint = self.entries["ai_endpoint"].text().strip() if provider == "openai" else ""
        key = self.entries["ai_key"].text().strip()
        try:
            if not ai.valid_model(model):
                raise c.ConnectorError("Enter a model name, for example gemini-2.5-flash.")
            if provider == "openai":
                endpoint = ai.validate_endpoint(endpoint)
            secrets = {"ai_key": ai.validate_ai_key(key)} if key else {}
            enable = self.toggles["ai_cloud"].isChecked()
            ack = self.toggles["ai_notice_ack"].isChecked()
            if enable and not ack:
                raise c.ConnectorError("Tick 'I have read the privacy notice' before enabling Cloud AI.")
            if enable and not (key or self.store.has("ai_key")):
                raise c.ConnectorError("Paste your API key before enabling Cloud AI.")
            # a saved key belongs to one endpoint: never send it somewhere else without a new key
            if (not key and self.store.has("ai_key") and provider == "openai"
                    and endpoint != self.store.setting("ai_endpoint")):
                raise c.ConnectorError("The endpoint changed, so paste that service's key again.")
            if enable and not self.store.setting("ai_cloud") and not self.confirm(
                    "Enable Cloud AI?", "Questions and a masked scan summary will be sent to your AI provider "
                    "when you press Send.\n\nFree-tier plans may keep submitted content. Continue?"):
                return
            self.store.update(secrets, {"ai_provider": provider, "ai_model": model, "ai_endpoint": endpoint,
                                        "ai_notice_ack": ack, "ai_cloud": enable})
        except c.ConnectorError as exc:
            self.say(str(exc), t.FAIL[1])
            return
        self.entries["ai_key"].clear()
        self.cloud.reset()
        self.refresh()
        self.say("Saved. The key is encrypted for your account." + (
            "" if self.toggles["ai_cloud"].isChecked() else " Cloud AI stays off until you enable it."), t.PASS[1])

    def remove(self) -> None:
        try:
            self.store.update({"ai_key": ""}, {"ai_cloud": False})
        except c.ConnectorError as exc:
            self.say(str(exc), t.FAIL[1])
            return
        self.cloud.reset()
        self.mode_name = MODES[0]
        self.refresh()
        self.say("Key removed and Cloud AI switched off.", t.PASS[1])
