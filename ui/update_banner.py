"""Dismissible notice shown above the pages when a newer release exists."""
from __future__ import annotations

import customtkinter as ctk

from core import __version__
from core.updater import Update

from . import theme as t
from .widgets import Badge, primary_button, secondary_button


class UpdateBanner(ctk.CTkFrame):
    def __init__(self, master, on_open, on_dismiss, on_verify=None):
        super().__init__(master, fg_color=t.ACCENT_SOFT, border_color=t.ACCENT_BORDER, border_width=1,
                         corner_radius=10)
        self.update_info: Update | None = None
        self.grid_columnconfigure(1, weight=1)
        Badge(self, "UPDATE", t.INFO, width=70).grid(row=0, column=0, padx=(14, 10), pady=10)
        self.message = ctk.CTkLabel(self, text="", font=t.font(12, True), text_color=t.TEXT, anchor="w",
                                    width=10)
        self.message.grid(row=0, column=1, sticky="ew")
        primary_button(self, "View Release", lambda: on_open(self.update_info), width=116).grid(
            row=0, column=2, padx=4, pady=8)
        self.verify_button = secondary_button(self, "Verify Download", lambda: on_verify(self.update_info),
                                              width=130) if on_verify else None
        if self.verify_button:
            self.verify_button.grid(row=0, column=3, padx=4, pady=8)
        secondary_button(self, "Dismiss", on_dismiss, width=84).grid(row=0, column=4, padx=(4, 12), pady=8)

    def show_update(self, update: Update):
        self.update_info = update
        self.message.configure(text=f"NetGit {update.version} is available. You have {__version__}.")
