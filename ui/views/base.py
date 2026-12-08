from __future__ import annotations

import customtkinter as ctk

from .. import theme as t
from ..feed import Feed
from ..scrolling import SmoothScrollableFrame


class View(ctk.CTkFrame):
    title = ""
    subtitle = ""

    def __init__(self, master, app):
        super().__init__(master, fg_color=t.BG, corner_radius=0)
        self.app = app
        self.grid_columnconfigure(0, weight=1)
        heading = ctk.CTkFrame(self, fg_color="transparent")
        heading.grid(row=0, column=0, sticky="ew", padx=24, pady=(16, 10))
        ctk.CTkLabel(heading, text=self.title, font=t.font(21, True), text_color=t.TEXT, height=28).pack(anchor="w")
        ctk.CTkLabel(heading, text=self.subtitle, font=t.font(12), text_color=t.MUTED, height=18).pack(anchor="w")

    def on_show(self):
        """Called whenever the page becomes visible."""

    def on_restore(self):
        """Called once after the window is restored or maximized; redraw only what really changed."""
        for child in self.winfo_children():
            sync = getattr(child, "sync", None)
            if callable(sync):
                sync()

    def on_report(self):
        """Called when a new scan result is available."""

    def feed(self, row: int) -> Feed:
        self.grid_rowconfigure(row, weight=1)
        feed = Feed(self)
        feed.grid(row=row, column=0, sticky="nsew", pady=(0, 6))
        return feed

    def scroller(self, row: int):
        self.grid_rowconfigure(row, weight=1)
        frame = SmoothScrollableFrame(self, fg_color=t.BG, corner_radius=0,
                                      scrollbar_button_color=t.BORDER_STRONG,
                                      scrollbar_button_hover_color=t.MUTED)
        frame.grid(row=row, column=0, sticky="nsew", padx=(12, 6), pady=(0, 8))
        frame.grid_columnconfigure(0, weight=1)
        return frame


def clear(frame):
    for child in frame.winfo_children():
        child.destroy()
