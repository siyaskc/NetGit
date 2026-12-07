"""Sidebar navigation and top system header."""
from __future__ import annotations

import tkinter

import customtkinter as ctk
from PIL import ImageTk

from core import __version__, osinfo
from core.logo import draw_logo

from . import glass
from . import theme as t
from .icons import draw_icon
from .widgets import Badge, secondary_button

CHECK_LABEL = "Check for updates"

NAV = [
    ("DIAGNOSTICS", [("dashboard", "Dashboard"), ("scan", "Full 360\u00b0 Scan"),
                     ("watch", "Watch Mode"), ("compare", "Compare PCs")]),
    ("ASSISTANT", [("assistant", "AI Assistant")]),
    ("TOOLS", [("nmap", "Nmap Scanner"), ("wireshark", "Wireshark / TShark"),
               ("connectors", "API Connectors")]),
    ("REPORTS", [("export", "Export & Reports")]),
]


class Sidebar(ctk.CTkFrame):
    def __init__(self, master, on_select, on_check_updates, on_auto_updates, auto_updates: bool, on_verify=None):
        super().__init__(master, width=216, corner_radius=0, fg_color=t.GLASS_PANEL)
        self.grid_propagate(False)
        self.pack_propagate(False)
        brand = ctk.CTkFrame(self, fg_color="transparent")
        brand.pack(fill="x", padx=16, pady=(16, 8))
        mark = draw_logo(128)
        self.logo = ctk.CTkImage(light_image=mark, dark_image=mark, size=(36, 36))
        ctk.CTkLabel(brand, text="", image=self.logo, width=36, height=36).pack(side="left")
        names = ctk.CTkFrame(brand, fg_color="transparent")
        names.pack(side="left", padx=10)
        ctk.CTkLabel(names, text="NetGit", font=t.font(16, True), text_color=t.TEXT, height=20).pack(anchor="w")
        ctk.CTkLabel(names, text="Network Advisor", font=t.font(11), text_color=t.MUTED, height=15).pack(anchor="w")
        self.buttons, self.markers, self.icons = {}, {}, {}
        for group, items in NAV:
            ctk.CTkLabel(self, text=group, font=t.font(10, True), text_color=t.MUTED, height=16).pack(
                anchor="w", padx=22, pady=(14, 4))
            for key, label in items:
                row = ctk.CTkFrame(self, fg_color="transparent", height=34)
                row.pack(fill="x", pady=1)
                marker = ctk.CTkFrame(row, width=3, height=20, corner_radius=2, fg_color=t.GLASS_PANEL)
                marker.pack(side="left", padx=(0, 7))
                self.icons[key] = tuple(
                    ctk.CTkImage(light_image=art, dark_image=art, size=(16, 16))
                    for art in (draw_icon(key, t.TEXT_2), draw_icon(key, t.ACCENT_HOVER)))
                button = ctk.CTkButton(row, text=label, image=self.icons[key][0], compound="left", anchor="w",
                                       height=34, corner_radius=7,
                                       fg_color="transparent", hover_color=t.HOVER, text_color=t.TEXT_2,
                                       font=t.font(12), command=lambda k=key: on_select(k))
                button.pack(side="left", fill="x", expand=True, padx=(0, 10))
                self.buttons[key], self.markers[key] = button, marker
        ctk.CTkLabel(self, text=f"v{__version__}  \u00b7  Diagnostics are read-only", font=t.font(10),
                     text_color=t.MUTED, height=16).pack(side="bottom", pady=(2, 10))
        self.auto_updates = ctk.BooleanVar(master=self, value=auto_updates)
        ctk.CTkCheckBox(self, text="Check at startup", variable=self.auto_updates,
                        command=lambda: on_auto_updates(bool(self.auto_updates.get())), font=t.font(11),
                        text_color=t.MUTED, fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER,
                        border_color=t.BORDER_STRONG, checkbox_width=14, checkbox_height=14, border_width=2,
                        corner_radius=3, height=18).pack(side="bottom", anchor="w", padx=22, pady=2)
        self.update_button = ctk.CTkButton(
            self, text=CHECK_LABEL, command=on_check_updates, height=26, corner_radius=7,
            fg_color="transparent", hover_color=t.HOVER, text_color=t.ACCENT, text_color_disabled=t.MUTED,
            font=t.font(11, True), anchor="w")
        self.update_button.pack(side="bottom", fill="x", padx=14)
        self.verify_button = ctk.CTkButton(
            self, text="Verify a download…", command=on_verify or (lambda: None), height=26, corner_radius=7,
            fg_color="transparent", hover_color=t.HOVER, text_color=t.TEXT_2, font=t.font(11), anchor="w")
        self.verify_button.pack(side="bottom", fill="x", padx=14)
        self.active = ""

    def select(self, key: str):
        for name in filter(None, (self.active, key)):
            on = name == key
            self.buttons[name].configure(image=self.icons[name][on], fg_color=t.GLASS_ACCENT if on else "transparent",
                                         text_color=t.ACCENT_HOVER if on else t.TEXT_2,
                                         font=t.font(12, on), border_width=1 if on else 0,
                                         border_color=t.ACCENT_BORDER)
            self.markers[name].configure(fg_color=t.ACCENT if on else t.GLASS_PANEL)
        self.active = key


class Header(ctk.CTkFrame):
    FIELDS = [("hostname", "HOSTNAME", 2), ("os", "OPERATING SYSTEM", 3),
              ("adapter", "ACTIVE ADAPTER", 2), ("local_ip", "LOCAL IP", 2)]

    def __init__(self, master, on_refresh, elevated: bool | None):
        super().__init__(master, corner_radius=0, fg_color=t.GLASS_PANEL)
        self.values = {}
        self.line = None
        if glass.effects_enabled():
            try:        # a thin royal-blue light along the top edge, clipped to the window width
                self._line_image = ImageTk.PhotoImage(glass.accent_line(2600, 3), master=self)
                self.line = tkinter.Label(self, image=self._line_image, bd=0, highlightthickness=0, anchor="w")
                self.line.place(x=0, y=0, relwidth=1, height=3)
            except Exception:
                self.line = None
        for column, (key, label, weight) in enumerate(self.FIELDS):
            self.grid_columnconfigure(column, weight=weight, uniform="header")
            cell = ctk.CTkFrame(self, fg_color="transparent")
            cell.grid(row=0, column=column, sticky="ew", padx=(24 if column == 0 else 8, 8), pady=9)
            ctk.CTkLabel(cell, text=label, font=t.font(9, True), text_color=t.MUTED, height=14).pack(anchor="w")
            value = ctk.CTkLabel(cell, text="Detecting\u2026", font=t.font(12, True), text_color=t.TEXT,
                                 height=19, width=10, anchor="w")
            value.pack(anchor="w", fill="x")
            self.values[key] = value
        side = ctk.CTkFrame(self, fg_color="transparent")
        side.grid(row=0, column=len(self.FIELDS), padx=(4, 18))
        if elevated is not None:
            on_word, off_word = osinfo.elevation_words()
            Badge(side, on_word if elevated else off_word, t.PASS if elevated else t.WARN,
                  width=80).pack(side="left", padx=8)
        secondary_button(side, "Refresh", on_refresh, width=76, height=28).pack(side="left")

    def update_info(self, info: dict):
        for key, label in self.values.items():
            text = str(info.get(key) or "Unknown")
            if key == "os":
                text = text.replace("Microsoft ", "")
            label.configure(text=text if len(text) <= 34 else text[:33] + "\u2026")
