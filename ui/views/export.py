from __future__ import annotations

import json
from tkinter import filedialog

import customtkinter as ctk

from core.export import build_payload, default_filename, render_text, save_report

from .. import theme as t
from ..widgets import Card, WrapLabel, primary_button, secondary_button, set_text, textbox
from .base import View


class ExportView(View):
    title = "Export & Reports"
    subtitle = "Privacy-safe reports you can attach to a ticket"

    def __init__(self, master, app):
        super().__init__(master, app)
        panel = Card(self)
        panel.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 10))
        panel.grid_columnconfigure(1, weight=1)
        self.anonymize = ctk.BooleanVar(master=self, value=True)
        ctk.CTkSwitch(panel, text="Anonymize hostname, user, domain, Wi-Fi name, IPs and MACs",
                      variable=self.anonymize, command=self.refresh, progress_color=t.ACCENT_BORDER,
                      fg_color=t.BORDER_STRONG, button_color=t.ACCENT, button_hover_color=t.ACCENT_HOVER,
                      text_color=t.TEXT, font=t.font(13)).grid(row=0, column=0, columnspan=2, sticky="w",
                                                              padx=16, pady=(14, 8))
        self.format = ctk.CTkSegmentedButton(
            panel, values=["TXT", "JSON"], command=lambda _: self.refresh(), font=t.font(12, True),
            fg_color=t.SUBTLE, selected_color=t.ACCENT_BORDER, selected_hover_color=t.ACCENT_BORDER,
            unselected_color=t.SUBTLE, unselected_hover_color=t.BORDER, text_color=t.TEXT)
        self.format.set("TXT")
        self.format.grid(row=1, column=0, sticky="w", padx=16, pady=(0, 12))
        buttons = ctk.CTkFrame(panel, fg_color="transparent")
        buttons.grid(row=1, column=1, sticky="e", padx=12, pady=(0, 12))
        self.copy_button = secondary_button(buttons, "Copy to Clipboard", self.copy, width=140)
        self.copy_button.pack(side="left", padx=4)
        self.save_button = primary_button(buttons, "Save Report…", self.save)
        self.save_button.pack(side="left", padx=4)
        self.message = WrapLabel(panel, "Redaction is best-effort: read the preview before sharing.",
                                 size=12, color=t.MUTED)
        self.message.grid(row=2, column=0, columnspan=2, sticky="ew", padx=16, pady=(0, 10))
        self.grid_rowconfigure(2, weight=1)
        self.preview = textbox(self)
        self.preview.configure(wrap="none", fg_color=t.SURFACE)
        self.preview.grid(row=2, column=0, sticky="nsew", padx=24, pady=(0, 18))
        self.content = ""
        self.refresh()

    def on_show(self):
        self.refresh()

    def on_report(self):
        self.refresh()

    def refresh(self):
        report = self.app.report
        state = "normal" if report else "disabled"
        self.copy_button.configure(state=state)
        self.save_button.configure(state=state)
        if not report:
            self.content = ""
            set_text(self.preview, "Run a scan to preview and export a report.")
            return
        payload = build_payload(report, self.app.analysis, self.anonymize.get())
        self.content = (json.dumps(payload, indent=2, ensure_ascii=False)
                        if self.format.get() == "JSON" else render_text(payload))
        set_text(self.preview, self.content)

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.content)
        self.message.configure(text="Report copied to the clipboard.", text_color=t.PASS[1])

    def save(self):
        extension = self.format.get().lower()
        path = filedialog.asksaveasfilename(
            parent=self, defaultextension=f".{extension}", initialfile=default_filename(extension),
            filetypes=[(f"{extension.upper()} report", f"*.{extension}")])
        if not path:
            return
        if not path.lower().endswith(f".{extension}"):
            path += f".{extension}"
        try:
            save_report(path, self.app.report, self.app.analysis, self.anonymize.get())
        except OSError as exc:
            self.message.configure(text=f"Could not save: {exc}", text_color=t.FAIL[1])
            return
        self.message.configure(text=f"Saved to {path}", text_color=t.PASS[1])
