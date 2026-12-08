"""Glass navigation rail and the top header bar."""
from __future__ import annotations

import getpass
import tkinter

import customtkinter as ctk
from PIL import ImageTk

from core import __version__, osinfo
from core.logo import draw_logo

from . import glass
from . import theme as t
from .icons import draw_icon
from .widgets import Badge, primary_button, secondary_button

CHECK_LABEL = "Check for updates"
SEARCH_HINT = "Search checks: dns, firewall, fail…"

NAV = [
    ("DIAGNOSTICS", [("dashboard", "Dashboard"), ("scan", "Full 360° Scan"),
                     ("watch", "Watch Mode"), ("compare", "Compare PCs")]),
    ("ASSISTANT", [("assistant", "AI Assistant")]),
    ("TOOLS", [("nmap", "Nmap Scanner"), ("wireshark", "Wireshark / TShark"),
               ("connectors", "API Connectors")]),
    ("REPORTS", [("export", "Export & Reports")]),
]


def user_name() -> str:
    """The signed-in user, upper-cased for the greeting. Never raises (some service accounts have no name)."""
    try:
        name = getpass.getuser()
    except Exception:
        name = ""
    return (name or "there").upper()[:18]


class Sidebar(ctk.CTkFrame):
    """A rounded, frosted rail: brand, grouped navigation with a pill and chevron on the active page, and a
    utility card (update check, download verification, version) at the bottom."""

    def __init__(self, master, on_select, on_check_updates, on_auto_updates, auto_updates: bool, on_verify=None):
        super().__init__(master, width=224, corner_radius=t.RADIUS_HERO, fg_color=t.GLASS_PANEL,
                         border_width=1, border_color=t.GLASS_EDGE_DARK)
        self.grid_propagate(False)
        self.pack_propagate(False)
        brand = ctk.CTkFrame(self, fg_color="transparent")
        brand.pack(fill="x", padx=16, pady=(16, 4))
        mark = draw_logo(128)
        self.logo = ctk.CTkImage(light_image=mark, dark_image=mark, size=(36, 36))
        ctk.CTkLabel(brand, text="", image=self.logo, width=36, height=36).pack(side="left")
        names = ctk.CTkFrame(brand, fg_color="transparent")
        names.pack(side="left", padx=10)
        ctk.CTkLabel(names, text="NetGit", font=t.font(16, True), text_color=t.TEXT, height=20).pack(anchor="w")
        ctk.CTkLabel(names, text="Network Advisor", font=t.font(11), text_color=t.MUTED, height=15).pack(anchor="w")

        self.buttons, self.chevrons, self.icons = {}, {}, {}
        for group, items in NAV:
            ctk.CTkLabel(self, text=group, font=t.font(10, True), text_color=t.MUTED, height=14).pack(
                anchor="w", padx=22, pady=(9, 2))
            for key, label in items:
                row = ctk.CTkFrame(self, fg_color="transparent", height=32)
                row.pack(fill="x", padx=10, pady=1)
                self.icons[key] = tuple(
                    ctk.CTkImage(light_image=art, dark_image=art, size=(16, 16))
                    for art in (draw_icon(key, t.TEXT_2), draw_icon(key, t.ACCENT_HOVER)))
                button = ctk.CTkButton(row, text=label, image=self.icons[key][0], compound="left", anchor="w",
                                       height=32, corner_radius=t.RADIUS_PILL, fg_color="transparent",
                                       hover_color=t.HOVER, text_color=t.TEXT_2, font=t.font(12),
                                       command=lambda k=key: on_select(k))
                button.pack(fill="x")
                # the chevron sits on top of the right end of the pill and only shows on the active page
                chevron = ctk.CTkLabel(row, text="", width=18, height=18, fg_color="transparent",
                                       font=t.font(14, True), text_color=t.ACCENT)
                chevron.place(relx=1.0, x=-12, rely=0.5, anchor="e")
                chevron.bind("<Button-1>", lambda _e, k=key: on_select(k))
                self.buttons[key], self.chevrons[key] = button, chevron

        # bottom utility card
        card = ctk.CTkFrame(self, fg_color=t.GLASS, corner_radius=t.RADIUS, border_width=1,
                            border_color=t.GLASS_EDGE_DARK)
        card.pack(side="bottom", fill="x", padx=12, pady=(6, 12))
        top = ctk.CTkFrame(card, fg_color="transparent")
        top.pack(fill="x", padx=12, pady=(10, 0))
        self.version_badge = Badge(top, f"v{__version__}", t.INFO, width=64)
        self.version_badge.pack(side="left")
        ctk.CTkLabel(top, text="Read-only", font=t.font(10), text_color=t.MUTED, height=18).pack(side="right")
        self.update_button = ctk.CTkButton(
            card, text=CHECK_LABEL, command=on_check_updates, height=26, corner_radius=t.RADIUS_PILL,
            fg_color="transparent", hover_color=t.HOVER, text_color=t.ACCENT, text_color_disabled=t.MUTED,
            font=t.font(11, True), anchor="w")
        self.update_button.pack(fill="x", padx=6, pady=(4, 0))
        self.verify_button = ctk.CTkButton(
            card, text="Verify a download…", command=on_verify or (lambda: None), height=26,
            corner_radius=t.RADIUS_PILL, fg_color="transparent", hover_color=t.HOVER, text_color=t.TEXT_2,
            font=t.font(11), anchor="w")
        self.verify_button.pack(fill="x", padx=6)
        self.auto_updates = ctk.BooleanVar(master=self, value=auto_updates)
        ctk.CTkCheckBox(card, text="Check at startup", variable=self.auto_updates,
                        command=lambda: on_auto_updates(bool(self.auto_updates.get())), font=t.font(11),
                        text_color=t.MUTED, fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER,
                        border_color=t.BORDER_STRONG, checkbox_width=14, checkbox_height=14, border_width=2,
                        corner_radius=3, height=18).pack(anchor="w", padx=14, pady=(2, 10))
        self.active = ""

    def select(self, key: str):
        for name in filter(None, (self.active, key)):
            on = name == key
            self.buttons[name].configure(image=self.icons[name][on], fg_color=t.GLASS_ACCENT if on else "transparent",
                                         text_color=t.ACCENT_HOVER if on else t.TEXT_2, font=t.font(12, on),
                                         border_width=1 if on else 0, border_color=t.ACCENT_BORDER)
            self.chevrons[name].configure(text="›" if on else "", fg_color=t.GLASS_ACCENT if on else "transparent")
        self.active = key


class Header(ctk.CTkFrame):
    """Greeting, search pill and the two main actions on the first row; live environment pills on the second."""
    FIELDS = [("hostname", "HOSTNAME"), ("os", "OPERATING SYSTEM"), ("adapter", "ACTIVE ADAPTER"),
              ("local_ip", "LOCAL IP")]

    def __init__(self, master, on_refresh, elevated: bool | None, on_run=None, on_search=None):
        super().__init__(master, corner_radius=t.RADIUS_HERO, fg_color=t.GLASS_PANEL, border_width=1,
                         border_color=t.GLASS_EDGE_DARK)
        self.values = {}
        self.user = user_name()
        self.on_search, self._search_job = on_search, None
        self.grid_columnconfigure(1, weight=1)

        self.greeting = ctk.CTkLabel(self, text=f"{self.user}  ·  Detecting…", font=t.font(15, True),
                                     text_color=t.TEXT, height=24, anchor="w", width=10)
        self.greeting.grid(row=0, column=0, sticky="w", padx=(20, 12), pady=(12, 4))
        self.search = ctk.CTkEntry(self, placeholder_text=SEARCH_HINT, height=34,
                                   corner_radius=17, fg_color=t.GLASS, border_color=t.GLASS_EDGE_DARK,
                                   border_width=1, text_color=t.TEXT, placeholder_text_color=t.MUTED,
                                   font=t.font(12))
        self.search.grid(row=0, column=1, sticky="ew", padx=6, pady=(12, 4))
        self.search.bind("<KeyRelease>", self._typed, add="+")
        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.grid(row=0, column=2, padx=(6, 16), pady=(12, 4))
        self.run_button = primary_button(actions, "Run Full 360° Scan", on_run or (lambda: None), width=164)
        self.run_button.pack(side="left", padx=(0, 6))
        secondary_button(actions, "Refresh", on_refresh, width=76).pack(side="left")

        pills = ctk.CTkFrame(self, fg_color="transparent")
        pills.grid(row=1, column=0, columnspan=3, sticky="ew", padx=16, pady=(0, 12))
        for column, (key, label) in enumerate(self.FIELDS):
            pills.grid_columnconfigure(column, weight=1, uniform="pill")
            pill = ctk.CTkFrame(pills, fg_color=t.GLASS, corner_radius=t.RADIUS_PILL, border_width=1,
                                border_color=t.GLASS_EDGE_LIGHT)
            pill.grid(row=0, column=column, sticky="ew", padx=4)
            ctk.CTkLabel(pill, text=label, font=t.font(9, True), text_color=t.MUTED, height=12,
                         anchor="w").pack(anchor="w", padx=12, pady=(5, 0))
            value = ctk.CTkLabel(pill, text="Detecting…", font=t.font(12, True), text_color=t.TEXT,
                                 height=18, width=10, anchor="w")
            value.pack(anchor="w", fill="x", padx=12, pady=(0, 5))
            self.values[key] = value
        self.badge = None
        if elevated is not None:
            on_word, off_word = osinfo.elevation_words()
            self.badge = Badge(pills, on_word if elevated else off_word, t.PASS if elevated else t.WARN, width=84)
            pills.grid_columnconfigure(len(self.FIELDS), weight=0)
            self.badge.grid(row=0, column=len(self.FIELDS), padx=(8, 4))

    # -- search
    def _typed(self, _event=None):
        if self._search_job:
            self.after_cancel(self._search_job)
        self._search_job = self.after(220, self._submit)

    def _submit(self):
        self._search_job = None
        if self.on_search:
            self.on_search(self.search.get().strip())

    def clear_search(self):
        self.search.delete(0, "end")
        self._submit()

    def update_info(self, info: dict):
        for key, label in self.values.items():
            text = str(info.get(key) or "Unknown")
            if key == "os":
                text = text.replace("Microsoft ", "")
            label.configure(text=text if len(text) <= 34 else text[:33] + "…")
        system = str(info.get("os") or "").replace("Microsoft ", "")
        self.greeting.configure(text=f"{self.user}  ·  {system}" if system else self.user)
