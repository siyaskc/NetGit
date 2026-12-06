"""The "Scan Profile & Modules" card: preset pills, grouped module boxes and optional targets."""
from __future__ import annotations

import customtkinter as ctk

from core import profiles

from . import theme as t
from .widgets import Card, WrapLabel, entry

# (attribute, label, placeholder)
TARGET_FIELDS = (
    ("sweep", "LAN sweep subnet", "Blank = this PC's subnet"),
    ("tls", "Extra TLS hosts", "intranet.company.com:443"),
    ("sites", "Websites to audit", "www.company.com"),
    ("smb", "File server (TCP 445)", "Optional host or IP"),
    ("rdp", "RDP host (TCP 3389)", "Optional host or IP"),
)


class ProfileCard(Card):
    def __init__(self, master):
        super().__init__(master)
        self.grid_columnconfigure(0, weight=1)
        self.expanded, self.targets_open = True, False
        self.vars = {m.key: ctk.BooleanVar(master=self, value=m.key in profiles.IT_DEFAULT)
                     for m in profiles.MODULES}
        self.authorized = ctk.BooleanVar(master=self, value=False)    # never remembered between runs

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=16, pady=(10, 0))
        header.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(header, text="Scan Profile & Modules", font=t.font(14, True), text_color=t.TEXT,
                     height=22).grid(row=0, column=0, sticky="w")
        self.summary = ctk.CTkLabel(header, text="", font=t.font(11), text_color=t.MUTED, height=18, anchor="w",
                                    width=10)
        self.summary.grid(row=0, column=1, sticky="ew", padx=12)
        self.toggle_button = self._link(header, "", lambda: self.set_expanded(not self.expanded))
        self.toggle_button.grid(row=0, column=2)

        pills = ctk.CTkFrame(self, fg_color="transparent")
        pills.grid(row=1, column=0, sticky="w", padx=13, pady=(6, 10))
        self.pills = {}
        for key, (label, _) in profiles.PRESETS.items():
            button = ctk.CTkButton(pills, text=label, height=28, width=40, corner_radius=14, border_width=1,
                                   font=t.font(11, True), command=lambda k=key: self.apply_preset(k))
            button.pack(side="left", padx=3)
            self.pills[key] = button

        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 8))
        ctk.CTkFrame(self.body, height=1, fg_color=t.BORDER, corner_radius=0).grid(
            row=0, column=0, columnspan=3, sticky="ew", pady=(0, 8))
        self.boxes = {}
        for column, group in enumerate(profiles.GROUPS):
            self.body.grid_columnconfigure(column, weight=1, uniform="group")
            frame = ctk.CTkFrame(self.body, fg_color="transparent")
            frame.grid(row=1, column=column, sticky="nw")
            ctk.CTkLabel(frame, text=group.upper(), font=t.font(10, True), text_color=t.MUTED, height=16).pack(
                anchor="w", pady=(0, 3))
            for module in (m for m in profiles.MODULES if m.group == group):
                box = ctk.CTkCheckBox(
                    frame, text=module.label, variable=self.vars[module.key], command=self.refresh,
                    font=t.font(12), text_color=t.TEXT, fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER,
                    border_color=t.BORDER_STRONG, checkmark_color=t.SURFACE, checkbox_width=16,
                    checkbox_height=16, border_width=2, corner_radius=4, height=24)
                box.pack(anchor="w", pady=1)
                self.boxes[module.key] = box

        self.targets_button = self._link(self.body, "", lambda: self.set_targets(not self.targets_open))
        self.targets_button.grid(row=2, column=0, columnspan=3, sticky="w", pady=(6, 0))
        self.targets = ctk.CTkFrame(self.body, fg_color=t.BG, corner_radius=8)
        self.targets.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(4, 0))
        self.entries = {}
        for number, (name, label, placeholder) in enumerate(TARGET_FIELDS):
            row, column = divmod(number, 3)
            self.targets.grid_columnconfigure(column, weight=1, uniform="target")
            cell = ctk.CTkFrame(self.targets, fg_color="transparent")
            cell.grid(row=row, column=column, sticky="ew", padx=8, pady=(4, 6))
            ctk.CTkLabel(cell, text=label, font=t.font(10, True), text_color=t.MUTED, height=16).pack(anchor="w")
            box = entry(cell, placeholder, 120)
            box.configure(height=30)
            box.pack(fill="x")
            self.entries[name] = box

        self.consent = ctk.CTkFrame(self, fg_color=t.WARN[0], corner_radius=8)
        self.consent.grid(row=3, column=0, sticky="ew", padx=16, pady=(0, 10))
        self.consent.grid_columnconfigure(1, weight=1)
        ctk.CTkCheckBox(self.consent, text="", variable=self.authorized, command=self._show_consent, width=24,
                        fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER, border_color=t.WARN[1], checkbox_width=16,
                        checkbox_height=16, border_width=2, corner_radius=4).grid(row=0, column=0, padx=(10, 2),
                                                                                  pady=5)
        WrapLabel(self.consent, "I am authorized to scan this network (required for the Port & LAN Sweep).",
                  size=11, color=t.WARN[1]).grid(row=0, column=1, sticky="ew", pady=5, padx=(0, 10))

        self.set_targets(False)
        self.set_expanded(True)
        self.refresh()

    @staticmethod
    def _link(master, text, command):
        return ctk.CTkButton(master, text=text, command=command, height=24, width=40, corner_radius=6,
                             fg_color="transparent", hover_color=t.ACCENT_SOFT, text_color=t.ACCENT,
                             font=t.font(11, True))

    # -- selection
    def selected(self) -> list[str]:
        return [m.key for m in profiles.MODULES if self.vars[m.key].get()]

    def select(self, modules):
        wanted = set(modules)
        for key, variable in self.vars.items():
            variable.set(key in wanted)
        self.refresh()

    def apply_preset(self, key: str):
        self.select(profiles.PRESETS[key][1])

    def refresh(self):
        chosen = self.selected()
        active = profiles.preset_for(chosen)
        for key, button in self.pills.items():
            on = key == active
            button.configure(fg_color=t.ACCENT if on else t.SURFACE, text_color=t.SURFACE if on else t.TEXT_2,
                             border_color=t.ACCENT if on else t.BORDER_STRONG,
                             hover_color=t.ACCENT_HOVER if on else t.ACCENT_SOFT)
        name = profiles.PRESETS[active][0] if active else "Custom profile"
        checks = len(profiles.check_ids(chosen))
        engines = sum(1 for m in profiles.ordered(chosen) if m.stage)
        extra = f" + {engines} engine{'s' if engines != 1 else ''}" if engines else ""
        self.summary.configure(text=f"{name}  ·  {len(chosen)} of {len(profiles.MODULES)} modules  ·  "
                                    f"{checks} checks{extra}")
        if "sweep" not in chosen:
            self.authorized.set(False)
        self._show_consent()

    def _show_consent(self):
        """Asked for whenever the sweep is ticked; tucked away with the card once given."""
        if self.vars["sweep"].get() and (self.expanded or not self.authorized.get()):
            self.consent.grid()
        else:
            self.consent.grid_remove()

    # -- collapsible parts
    def set_expanded(self, expanded: bool):
        self.expanded = expanded
        if expanded:
            self.body.grid()
        else:
            self.body.grid_remove()
        self.toggle_button.configure(text="Hide modules  ▴" if expanded else "Show modules  ▾")
        if hasattr(self, "consent"):
            self._show_consent()

    def set_targets(self, opened: bool):
        self.targets_open = opened
        if opened:
            self.targets.grid()
        else:
            self.targets.grid_remove()
        self.targets_button.configure(text=("▾" if opened else "▸") + "  Targets & options (optional)")

    def text(self, name: str) -> str:
        return self.entries[name].get().strip()
