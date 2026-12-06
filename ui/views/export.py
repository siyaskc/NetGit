from __future__ import annotations

from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from core.export import build_payload, default_filename, render_text, save_report
from engine.external import open_unelevated

from .. import theme as t
from ..widgets import Card, WrapLabel, primary_button, secondary_button, set_text, textbox
from .base import View


HINT = ("Applies to every format; JSON is for Compare PCs. Redaction is best-effort: "
        "read the report before sharing.")


class ExportView(View):
    title = "Export & Reports"
    subtitle = "Executive PDF and HTML reports, privacy-safe by default"

    def __init__(self, master, app):
        super().__init__(master, app)
        panel = Card(self)
        panel.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 10))
        panel.grid_columnconfigure(1, weight=1)
        self.anonymize = ctk.BooleanVar(master=self, value=True)
        ctk.CTkSwitch(panel, text="Anonymize sensitive data (host, user, domain, Wi-Fi name, IPs, MACs)",
                      variable=self.anonymize, command=self.refresh, progress_color=t.ACCENT_BORDER,
                      fg_color=t.BORDER_STRONG, button_color=t.ACCENT, button_hover_color=t.ACCENT_HOVER,
                      text_color=t.TEXT, font=t.font(13)).grid(row=0, column=0, columnspan=2, sticky="w",
                                                              padx=16, pady=(14, 8))
        buttons = ctk.CTkFrame(panel, fg_color="transparent")
        buttons.grid(row=1, column=0, columnspan=2, sticky="w", padx=12, pady=(0, 6))
        self.pdf_button = primary_button(buttons, "Export PDF Report", lambda: self.save("pdf"), width=160)
        self.html_button = primary_button(buttons, "Export HTML Report", lambda: self.save("html"), width=170)
        self.txt_button = secondary_button(buttons, "Export TXT", lambda: self.save("txt"), width=100)
        self.json_button = secondary_button(buttons, "JSON", lambda: self.save("json"), width=70)
        self.copy_button = secondary_button(buttons, "Copy Text", self.copy, width=100)
        self.save_buttons = (self.pdf_button, self.html_button, self.txt_button, self.json_button)
        for button in (*self.save_buttons, self.copy_button):
            button.pack(side="left", padx=4)
        footer = ctk.CTkFrame(panel, fg_color="transparent")
        footer.grid(row=2, column=0, columnspan=2, sticky="ew", padx=16, pady=(0, 10))
        footer.grid_columnconfigure(0, weight=1)
        self.message = WrapLabel(footer, HINT, size=12, color=t.MUTED)
        self.message.grid(row=0, column=0, sticky="ew")
        self.open_button = secondary_button(footer, "Open Last Export", self.open_last, width=140, height=28)
        self.open_button.grid(row=0, column=1, padx=(8, 0))
        self.open_button.grid_remove()
        self.saved: Path | None = None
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
        for button in (*self.save_buttons, self.copy_button):
            button.configure(state="normal" if report else "disabled")
        if not report:
            self.content = ""
            set_text(self.preview, "Run a scan to preview and export a report.")
            return
        self.content = render_text(build_payload(report, self.app.analysis, self.anonymize.get()))
        set_text(self.preview, self.content)

    def _say(self, text, color=t.MUTED):
        self.message.configure(text=text, text_color=color)

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.content)
        self._say("Text report copied to the clipboard.", t.PASS[1])

    def save(self, extension: str) -> bool | None:
        """True if saved, False if it failed, None if nothing was attempted."""
        if not self.app.report:
            return None
        path = filedialog.asksaveasfilename(
            parent=self.app, defaultextension=f".{extension}", initialfile=default_filename(extension),
            filetypes=[(f"{extension.upper()} report", f"*.{extension}")])
        if not path:
            return None
        if not path.lower().endswith(f".{extension}"):
            path += f".{extension}"
        try:
            self.saved = save_report(path, self.app.report, self.app.analysis, self.anonymize.get())
        except Exception as exc:  # disk errors, a file open in a viewer, or a layout problem
            self._say(f"Could not export: {exc}", t.FAIL[1])
            return False
        kind = "anonymized " if self.anonymize.get() else ""
        self._say(f"Saved {kind}{extension.upper()} report to {path}", t.PASS[1])
        if extension == "json":
            self.open_button.grid_remove()
        else:
            self.open_button.grid()
        return True

    def open_last(self):
        if self.saved and self.saved.is_file():
            open_unelevated(str(self.saved))
