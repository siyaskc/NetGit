"""Sidebar navigation and top system header."""
from __future__ import annotations

import customtkinter as ctk

from core import __version__

from . import theme as t
from .widgets import Badge, secondary_button

NAV = [("dashboard", "▦", "Dashboard"), ("scan", "◎", "Full 360° Scan"),
       ("watch", "∿", "Watch Mode"), ("compare", "⇄", "Compare PCs"),
       ("export", "⤓", "Export & Reports")]


class Sidebar(ctk.CTkFrame):
    def __init__(self, master, on_select):
        super().__init__(master, width=224, corner_radius=0, fg_color=t.SURFACE)
        self.grid_propagate(False)
        self.pack_propagate(False)
        brand = ctk.CTkFrame(self, fg_color="transparent")
        brand.pack(fill="x", padx=18, pady=(20, 22))
        ctk.CTkLabel(brand, text="N", width=38, height=38, corner_radius=10, fg_color=t.ACCENT,
                     text_color=t.SURFACE, font=t.font(18, True)).pack(side="left")
        names = ctk.CTkFrame(brand, fg_color="transparent")
        names.pack(side="left", padx=10)
        ctk.CTkLabel(names, text="NetGit", font=t.font(18, True), text_color=t.TEXT, height=20).pack(anchor="w")
        ctk.CTkLabel(names, text="Network Advisor", font=t.font(11), text_color=t.MUTED, height=16).pack(anchor="w")
        self.buttons = {}
        for key, icon, label in NAV:
            button = ctk.CTkButton(self, text=f"  {icon}   {label}", anchor="w", height=40, corner_radius=8,
                                   fg_color="transparent", hover_color=t.SUBTLE, text_color=t.TEXT_2,
                                   font=t.font(13), command=lambda k=key: on_select(k))
            button.pack(fill="x", padx=12, pady=2)
            self.buttons[key] = button
        ctk.CTkLabel(self, text=f"v{__version__}  ·  100% read-only", font=t.font(11),
                     text_color=t.MUTED).pack(side="bottom", pady=14)

    def select(self, key: str):
        for name, button in self.buttons.items():
            active = name == key
            button.configure(fg_color=t.ACCENT_SOFT if active else "transparent",
                             text_color=t.ACCENT_HOVER if active else t.TEXT_2,
                             font=t.font(13, active))


class Header(ctk.CTkFrame):
    FIELDS = [("hostname", "HOSTNAME", 2), ("os", "OPERATING SYSTEM", 3),
              ("adapter", "ACTIVE ADAPTER", 2), ("local_ip", "LOCAL IP", 2)]

    def __init__(self, master, on_refresh, elevated: bool | None):
        super().__init__(master, corner_radius=0, fg_color=t.SURFACE)
        self.values = {}
        for column, (key, label, weight) in enumerate(self.FIELDS):
            self.grid_columnconfigure(column, weight=weight, uniform="header")
            cell = ctk.CTkFrame(self, fg_color="transparent")
            cell.grid(row=0, column=column, sticky="ew", padx=(20 if column == 0 else 8, 8), pady=10)
            ctk.CTkLabel(cell, text=label, font=t.font(10, True), text_color=t.MUTED, height=16).pack(anchor="w")
            value = ctk.CTkLabel(cell, text="Detecting…", font=t.font(13, True), text_color=t.TEXT,
                                 height=20, width=10, anchor="w")
            value.pack(anchor="w", fill="x")
            self.values[key] = value
        side = ctk.CTkFrame(self, fg_color="transparent")
        side.grid(row=0, column=len(self.FIELDS), padx=(4, 18))
        if elevated is not None:
            Badge(side, "ADMIN" if elevated else "NOT ADMIN", t.PASS if elevated else t.WARN,
                  width=84).pack(side="left", padx=8)
        secondary_button(side, "Refresh", on_refresh, width=80, height=30).pack(side="left")

    def update_info(self, info: dict):
        for key, label in self.values.items():
            text = str(info.get(key) or "Unknown")
            if key == "os":
                text = text.replace("Microsoft ", "")
            label.configure(text=text if len(text) <= 34 else text[:33] + "…")
