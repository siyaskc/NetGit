"""NetGit AI Assistant: ask about the latest scan. Offline by default; cloud AI is opt-in."""
from __future__ import annotations

import itertools
from tkinter import messagebox

import customtkinter as ctk

from core import ai_agent as ai
from core import connectors as c

from . import theme as t
from .views.base import View
from .widgets import (Card, Segmented, WrapLabel, entry, option_menu, primary_button, secondary_button,
                      set_text, textbox)

TABS = ("Chat", "Cloud AI settings")
MODES = ("Offline agent", "Cloud AI")
SAVED = "Saved (encrypted). Type to replace."
WELCOME = ("Hi! I answer from your latest NetGit scan and a built-in networking knowledge base. In Offline mode "
           "everything stays on this PC. Run a scan from the Dashboard, then ask me what is wrong, why the "
           "network is slow, how to fix it, or what a term means. I only explain: I never change settings or "
           "run commands.")


def check(master, text, variable, command=None):
    return ctk.CTkCheckBox(master, text=text, variable=variable, command=command, font=t.font(12),
                           text_color=t.TEXT, fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER,
                           border_color=t.BORDER_STRONG, checkbox_width=18, checkbox_height=18,
                           border_width=2, corner_radius=4)


def describe_masked(counts: dict) -> str:
    if not counts:
        return "nothing needed masking"
    names = {"PRIVATE-IP": "private IPs", "PUBLIC-IP": "public IPs", "APIPA-IP": "APIPA IPs", "IPV6": "IPv6",
             "MAC": "MAC addresses", "HOST": "host names", "HOSTNAME": "host names", "USER": "user names",
             "TOKEN": "tokens", "EMAIL": "e-mail addresses", "SERVER": "servers", "NETWORK": "network names",
             "SSID": "Wi-Fi names", "DOMAIN": "domains", "CREDENTIAL": "credentials", "WEBHOOK": "webhooks"}
    return "masked " + ", ".join(f"{n} {names.get(k, k.lower())}" for k, n in sorted(counts.items()))


class AssistantView(View):
    title = "NetGit AI Assistant"
    subtitle = "Ask about your network and the latest scan. Offline by default: nothing leaves this PC."

    def __init__(self, master, app):
        super().__init__(master, app)
        self.store: c.ConfigStore = app.store
        self.confirm = messagebox.askyesno
        self.offline = ai.OfflineAgent()
        self.cloud = ai.CloudAssistant(self.store, app.http)
        self.jobs = itertools.count(1)
        self.job = 0                  # id of the request whose answer is awaited; 0 when idle
        self.entries: dict[str, ctk.CTkEntry] = {}
        self.toggles: dict[str, ctk.BooleanVar] = {}

        self.tabs = Segmented(self, TABS, command=self.select, width=140)
        self.tabs.grid(row=1, column=0, sticky="w", padx=24, pady=(0, 8))
        self.grid_rowconfigure(2, weight=1)
        self.pages = {}
        for name, builder in zip(TABS, (self._chat, self._settings)):
            page = ctk.CTkFrame(self, fg_color=t.BG, corner_radius=0)
            page.grid(row=2, column=0, sticky="nsew")
            page.grid_columnconfigure(0, weight=1)
            builder(page)
            self.pages[name] = page
        self.select(TABS[0])
        self.note(WELCOME)
        if self.store.warning:
            self.note(self.store.warning)
        self.refresh()

    # -- layout ---------------------------------------------------------------------------------
    def _chat(self, page):
        page.grid_rowconfigure(1, weight=1)
        top = ctk.CTkFrame(page, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=24, pady=(0, 8))
        ctk.CTkLabel(top, text="Answer with", font=t.font(12, True), text_color=t.TEXT_2).pack(side="left")
        self.mode = Segmented(top, MODES, command=self.set_mode, width=120)
        self.mode.pack(side="left", padx=10)
        self.mode.set(MODES[0])
        self.context = ctk.CTkLabel(top, text="", font=t.font(11), text_color=t.MUTED, anchor="e")
        self.context.pack(side="right")
        self.transcript = textbox(page, mono=False)
        self.transcript.grid(row=1, column=0, sticky="nsew", padx=24, pady=(0, 8))
        for tag, color in (("you", t.ACCENT_HOVER), ("bot", t.TEXT), ("note", t.MUTED), ("error", t.FAIL[1])):
            self.transcript.tag_config(tag, foreground=color)
        self.transcript.configure(state="disabled")
        chips = ctk.CTkFrame(page, fg_color="transparent")
        chips.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 6))
        for text in ai.SUGGESTIONS[:4]:
            secondary_button(chips, text, lambda q=text: self.ask(q), width=10, height=28,
                             ).pack(side="left", padx=4)
        row = ctk.CTkFrame(page, fg_color="transparent")
        row.grid(row=3, column=0, sticky="ew", padx=24, pady=(0, 14))
        row.grid_columnconfigure(0, weight=1)
        self.input = entry(row, "Ask a question, e.g. why is my DNS failing?", 400)
        self.input.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.input.bind("<Return>", lambda _e: self.ask())
        self.send_button = primary_button(row, "Send", self.ask, width=84)
        self.send_button.grid(row=0, column=1, padx=3)
        self.preview_button = secondary_button(row, "Preview", self.preview, width=84)
        self.preview_button.grid(row=0, column=2, padx=3)
        secondary_button(row, "Clear", self.clear, width=70).grid(row=0, column=3, padx=3)

    def _settings(self, page):
        scroll = ctk.CTkScrollableFrame(page, fg_color=t.BG, corner_radius=0)
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(0, weight=1)
        notice = Card(scroll, fg_color=t.WARN[0])
        notice.grid(row=0, column=0, sticky="ew", padx=24, pady=(0, 8))
        notice.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(notice, text="Privacy notice", font=t.font(14, True), text_color=t.WARN[1], height=20).grid(
            row=0, column=0, sticky="w", padx=16, pady=(12, 0))
        WrapLabel(notice, ai.PRIVACY_NOTICE, size=12, color=t.TEXT_2).grid(
            row=1, column=0, sticky="ew", padx=16, pady=(2, 12))
        card = Card(scroll)
        card.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 8))
        card.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(card, text="Cloud AI connector (optional)", font=t.font(14, True), text_color=t.TEXT,
                     height=20).grid(row=0, column=0, columnspan=2, sticky="w", padx=16, pady=(12, 4))
        self.provider = option_menu(card, [p["label"] for p in ai.PROVIDERS.values()], width=420,
                                    command=self._provider_changed)
        self._row(card, 1, "Provider", self.provider)
        self.entries["ai_model"] = entry(card, "Model name", 300)
        self._row(card, 2, "Model", self.entries["ai_model"])
        self.entries["ai_endpoint"] = entry(card, "https://api.openai.com/v1", 300)
        self._row(card, 3, "Endpoint", self.entries["ai_endpoint"])
        self.entries["ai_key"] = entry(card, "Paste your own API key", 300)
        self.entries["ai_key"].configure(show="•")
        self.entries["ai_key"].placeholder = "Paste your own API key"
        self._row(card, 4, "API key", self.entries["ai_key"])
        for row, (name, label) in enumerate((
                ("ai_notice_ack", "I have read the privacy notice above"),
                ("ai_cloud", "Enable Cloud AI (off by default)"),
                ("restore", "Show real values in answers (placeholders are swapped back on this PC only)")), 5):
            variable = ctk.BooleanVar(master=self, value=name == "restore")
            self.toggles[name] = variable
            check(card, label, variable).grid(row=row, column=0, columnspan=2, sticky="w", padx=16, pady=3)
        bar = ctk.CTkFrame(card, fg_color="transparent")
        bar.grid(row=8, column=0, columnspan=2, sticky="w", padx=12, pady=(6, 4))
        primary_button(bar, "Save", self.save, width=80).pack(side="left", padx=4)
        secondary_button(bar, "Remove Key and Disable", self.remove, width=190).pack(side="left", padx=4)
        self.status = WrapLabel(card, "", size=11, color=t.MUTED)
        self.status.grid(row=9, column=0, columnspan=2, sticky="ew", padx=16, pady=(0, 12))
        self.status.grid_remove()
        WrapLabel(card, "Use your own key. Gemini keys come from Google AI Studio and have a free tier. For an "
                        "OpenAI-compatible service enter its base URL; a local model such as Ollama "
                        "(http://localhost:11434/v1) never leaves this PC. Model names change over time: use "
                        "one your provider currently offers.", size=11, color=t.MUTED).grid(
            row=10, column=0, columnspan=2, sticky="ew", padx=16, pady=(0, 12))

    @staticmethod
    def _row(card, row, label, widget):
        ctk.CTkLabel(card, text=label, font=t.font(12, True), text_color=t.TEXT_2, anchor="w", width=100).grid(
            row=row, column=0, sticky="w", padx=(16, 8), pady=3)
        widget.grid(row=row, column=1, sticky="w", padx=(0, 16), pady=3)

    # -- transcript ----------------------------------------------------------------------------
    def add(self, tag: str, text: str, label: str = "") -> None:
        box = self.transcript
        box.configure(state="normal")
        if label:
            box.insert("end", label + "\n", "you" if tag == "you" else "note")
        box.insert("end", text.strip() + "\n\n", tag)
        box.configure(state="disabled")
        box.see("end")

    def note(self, text: str) -> None:
        self.add("note", text)

    def clear(self):
        self.job = 0                    # a late cloud answer is dropped
        self.cloud.reset()
        set_text(self.transcript, "")
        self._busy(False)
        self.note(WELCOME)

    def say(self, text: str, color=t.MUTED) -> None:
        self.status.configure(text=text, text_color=color)
        self.status.grid()

    # -- state ---------------------------------------------------------------------------------
    def select(self, name):
        self.tabs.set(name)
        self.pages[name].tkraise()

    def refresh(self):
        provider = self.store.setting("ai_provider")
        self.provider.set(ai.PROVIDERS.get(provider, ai.PROVIDERS["gemini"])["label"])
        for name in ("ai_model", "ai_endpoint"):
            box = self.entries[name]
            if not box.get():
                box.insert(0, self.store.setting(name) or (
                    ai.PROVIDERS[provider][name.split("_")[1]] if provider in ai.PROVIDERS else ""))
        self.entries["ai_key"].configure(
            placeholder_text=SAVED if self.store.has("ai_key") else self.entries["ai_key"].placeholder)
        self.toggles["ai_notice_ack"].set(self.store.setting("ai_notice_ack"))
        self.toggles["ai_cloud"].set(self.store.setting("ai_cloud"))
        self._provider_changed(self.provider.get(), keep=True)
        report, analysis = self.app.report, self.app.analysis
        if report is None:
            self.context.configure(text="No scan yet. Run one from the Dashboard.")
        else:
            self.context.configure(text=f"Using the scan from {report.started[11:16]}  ·  "
                                        f"verdict: {analysis.verdict if analysis else 'n/a'}")
        self.preview_button.configure(state="normal" if self.mode.get() == MODES[1] else "disabled")

    def on_show(self):
        self.refresh()

    def on_report(self):
        self.refresh()
        self.cloud.reset()              # new scan, new conversation: placeholders start again
        self.note("A new scan is loaded. Ask me about it.")

    def _busy(self, busy: bool):
        self.send_button.configure(state="disabled" if busy else "normal",
                                   text="Thinking…" if busy else "Send")

    def _provider_changed(self, label, keep=False):
        key = next((k for k, p in ai.PROVIDERS.items() if p["label"] == label), "gemini")
        endpoint = self.entries["ai_endpoint"]
        endpoint.configure(state="normal" if key == "openai" else "disabled")
        if not keep:
            model = self.entries["ai_model"]
            model.delete(0, "end")
            model.insert(0, ai.PROVIDERS[key]["model"])
            endpoint.configure(state="normal")
            endpoint.delete(0, "end")
            endpoint.insert(0, ai.PROVIDERS[key]["endpoint"])
            endpoint.configure(state="normal" if key == "openai" else "disabled")

    def _provider_key(self) -> str:
        return next((k for k, p in ai.PROVIDERS.items() if p["label"] == self.provider.get()), "gemini")

    # -- chatting ------------------------------------------------------------------------------
    def set_mode(self, name):
        if name == MODES[1]:
            reason = self.cloud.not_ready()
            if reason:
                self.mode.set(MODES[0])
                self.note(reason)
                self.select(TABS[1])
                self.say(reason, t.WARN[1])
                return
            self.note("Cloud AI is on. Your question and a masked scan summary will be sent to your provider "
                      "when you press Send. Use Preview to see exactly what would be sent.")
        else:
            self.note("Offline agent: nothing leaves this PC.")
        self.mode.set(name)
        self.refresh()

    def ask(self, question: str | None = None):
        text = (question if isinstance(question, str) else self.input.get()).strip()
        if not text or self.job:
            return
        self.input.delete(0, "end")
        self.add("you", text, "You")
        report, analysis = self.app.report, self.app.analysis
        if self.mode.get() == MODES[0]:
            answer = self.offline.answer(text, report, analysis)
            self.add("bot", answer.text, "NetGit (offline)")
            return
        self.cloud.restore_values = bool(self.toggles["restore"].get())
        self.job = next(self.jobs)
        job = self.job
        self._busy(True)
        ai.run_async(lambda: self.cloud.ask(text, report, analysis),
                     lambda kind, value: self.app.post("ai", job, kind, value))

    def event(self, job, kind, value):
        """Delivered on the UI thread by the app's event queue."""
        if job != self.job:
            return                      # cleared or superseded
        self.job = 0
        self._busy(False)
        if kind == "ok":
            self.add("bot", value.text, "NetGit (cloud AI)")
            self.add("note", f"Sent after masking: {describe_masked(value.redactions)}. "
                             "AI answers can be wrong: check before acting.")
        else:
            self.add("error", value, "Cloud AI problem")

    def preview(self):
        text = self.input.get().strip() or "(your question appears here)"
        self.add("note", "This is exactly what would be sent to the provider:\n\n"
                 + self.cloud.prepare(text, self.app.report, self.app.analysis))

    # -- settings ------------------------------------------------------------------------------
    def save(self):
        provider = self._provider_key()
        model = self.entries["ai_model"].get().strip()
        endpoint = self.entries["ai_endpoint"].get().strip() if provider == "openai" else ""
        key = self.entries["ai_key"].get().strip()
        try:
            if not ai.valid_model(model):
                raise c.ConnectorError("Enter a model name, for example gemini-2.5-flash.")
            if provider == "openai":
                endpoint = ai.validate_endpoint(endpoint)
            secrets = {"ai_key": ai.validate_ai_key(key)} if key else {}
            enable = bool(self.toggles["ai_cloud"].get())
            ack = bool(self.toggles["ai_notice_ack"].get())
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
        self.entries["ai_key"].delete(0, "end")
        self.cloud.reset()
        self.focus_set()
        self.refresh()
        self.say("Saved. The key is encrypted for your account." + ("" if self.toggles["ai_cloud"].get()
                 else " Cloud AI stays off until you enable it."), t.PASS[1])

    def remove(self):
        try:
            self.store.update({"ai_key": ""}, {"ai_cloud": False})
        except c.ConnectorError as exc:
            self.say(str(exc), t.FAIL[1])
            return
        self.cloud.reset()
        self.mode.set(MODES[0])
        self.refresh()
        self.say("Key removed and Cloud AI switched off.", t.PASS[1])
