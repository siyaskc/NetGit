"""Reusable widgets."""
from __future__ import annotations

import tkinter

import customtkinter as ctk

from . import theme as t


class Card(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        options = {"fg_color": t.SURFACE, "border_color": t.BORDER, "border_width": 1, "corner_radius": 12}
        options.update(kwargs)
        super().__init__(master, **options)


class WrapLabel(ctk.CTkLabel):
    """Left-aligned label that re-wraps to the width its layout gives it."""

    def __init__(self, master, text="", size=13, bold=False, color=t.TEXT, mono=False, **kwargs):
        super().__init__(master, text=text, font=t.font(size, bold, mono), text_color=color,
                         anchor="w", justify="left", wraplength=320, width=10, **kwargs)
        self._wrap = 320
        tkinter.Misc.bind(self, "<Configure>", self._rewrap, "+")

    def _rewrap(self, event):
        wrap = int(event.width / ctk.ScalingTracker.get_widget_scaling(self)) - 6
        if wrap > 80 and abs(wrap - self._wrap) > 6:
            self._wrap = wrap
            self.configure(wraplength=wrap)


class Badge(ctk.CTkLabel):
    def __init__(self, master, text: str, colors: tuple[str, str], width: int = 58):
        super().__init__(master, text=text, fg_color=colors[0], text_color=colors[1], corner_radius=8,
                         font=t.font(11, True), width=width, height=24)

    def set(self, text: str, colors: tuple[str, str]):
        self.configure(text=text, fg_color=colors[0], text_color=colors[1])


def primary_button(master, text, command, width=150, **kwargs):
    return ctk.CTkButton(master, text=text, command=command, width=width, height=36, corner_radius=8,
                         fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER, text_color=t.SURFACE,
                         text_color_disabled="#DBEAFE", font=t.font(13, True), **kwargs)


def secondary_button(master, text, command, width=120, height=36, **kwargs):
    return ctk.CTkButton(master, text=text, command=command, width=width, height=height, corner_radius=8,
                         fg_color=t.SURFACE, hover_color=t.SUBTLE, text_color=t.TEXT,
                         border_width=1, border_color=t.BORDER_STRONG, font=t.font(12, True), **kwargs)


def entry(master, placeholder="", width=200):
    return ctk.CTkEntry(master, placeholder_text=placeholder, width=width, height=36, corner_radius=8,
                        fg_color=t.SURFACE, border_color=t.BORDER_STRONG, border_width=1,
                        text_color=t.TEXT, placeholder_text_color=t.MUTED, font=t.font(13))


def textbox(master, height=160, mono=True):
    return ctk.CTkTextbox(master, height=height, fg_color=t.BG, border_color=t.BORDER, border_width=1,
                          text_color=t.TEXT, corner_radius=8, font=t.font(12, mono=mono), wrap="word")


def set_text(box: ctk.CTkTextbox, content: str) -> None:
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("1.0", content)
    box.configure(state="disabled")


class CopyButton(ctk.CTkButton):
    """One click puts the command on the clipboard. Nothing is ever executed."""

    def __init__(self, master, command_text: str, label: str = "Copy Fix Command"):
        super().__init__(master, text=label, command=self.copy, width=140, height=30, corner_radius=8,
                         fg_color=t.ACCENT_SOFT, hover_color="#DBEAFE", text_color=t.ACCENT_HOVER,
                         border_width=1, border_color=t.ACCENT_BORDER, font=t.font(12, True))
        self.command_text, self.label = command_text, label

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.command_text)
        self.configure(text="Copied ✓")
        self.after(1600, lambda: self.winfo_exists() and self.configure(text=self.label))


class CommandBox(ctk.CTkFrame):
    def __init__(self, master, command: str):
        super().__init__(master, fg_color=t.SUBTLE, corner_radius=8)
        self.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(self, text="Command (review before running; NetGit never runs it)",
                     font=t.font(11), text_color=t.MUTED, anchor="w").grid(
            row=0, column=0, sticky="w", padx=12, pady=(6, 0))
        WrapLabel(self, command, size=12, mono=True).grid(row=1, column=0, sticky="ew", padx=12, pady=(2, 8))


class ResultCard(Card):
    """Expandable result of a single check."""

    def __init__(self, master, result):
        super().__init__(master)
        self.result = result
        self.expanded = False
        self.body = None
        self.grid_columnconfigure(2, weight=1)
        status = result.status.value
        self.chevron = ctk.CTkLabel(self, text="▸", width=18, font=t.font(14), text_color=t.MUTED)
        self.chevron.grid(row=0, column=0, rowspan=2, padx=(12, 4), pady=12)
        badge = Badge(self, status, t.STATUS[status])
        badge.grid(row=0, column=1, rowspan=2, padx=(0, 12))
        title = ctk.CTkLabel(self, text=result.title, font=t.font(14, True), text_color=t.TEXT, anchor="w")
        title.grid(row=0, column=2, sticky="ew", pady=(10, 0), padx=(0, 14))
        summary = WrapLabel(self, result.summary, size=12, color=t.TEXT_2)
        summary.grid(row=1, column=2, sticky="ew", pady=(0, 10), padx=(0, 14))
        self.copy_button = None
        if result.fix_command:
            self.copy_button = CopyButton(self, result.fix_command)
            self.copy_button.grid(row=0, column=3, rowspan=2, padx=(4, 14))
        for widget in (self, self.chevron, badge, title, summary):
            widget.bind("<Button-1>", self.toggle)
            widget.configure(cursor="hand2")

    def toggle(self, _event=None):
        self.expanded = not self.expanded
        self.chevron.configure(text="▾" if self.expanded else "▸")
        if not self.expanded:
            self.body.grid_remove()
            return
        if self.body is None:
            self.body = self._build_body()
        self.body.grid(row=2, column=0, columnspan=4, sticky="ew", padx=14, pady=(0, 14))

    def _build_body(self):
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.grid_columnconfigure(0, weight=1)
        ctk.CTkFrame(body, height=1, fg_color=t.BORDER).grid(row=0, column=0, sticky="ew", pady=(0, 8))
        r = self.result
        row = 1
        if r.details:
            WrapLabel(body, "\n".join(r.details), size=12, color=t.TEXT_2).grid(row=row, column=0, sticky="ew")
            row += 1
        if r.recommendation:
            ctk.CTkLabel(body, text="Recommended solution", font=t.font(12, True), text_color=t.TEXT,
                         anchor="w").grid(row=row, column=0, sticky="w", pady=(8, 0))
            WrapLabel(body, r.recommendation, size=12, color=t.TEXT_2).grid(row=row + 1, column=0, sticky="ew")
            row += 2
        if r.fix_command:
            CommandBox(body, r.fix_command).grid(row=row, column=0, sticky="ew", pady=(10, 0))
            row += 1
        ctk.CTkLabel(body, text=f"{r.layer}  ·  {r.duration_ms} ms", font=t.font(11),
                     text_color=t.MUTED, anchor="w").grid(row=row, column=0, sticky="w", pady=(6, 0))
        return body


class SummaryBanner(Card):
    """AI Root-Cause Summary with prioritized solutions."""

    def __init__(self, master, analysis, show_steps: bool = True, partial: bool = False):
        super().__init__(master, fg_color=t.ACCENT_SOFT, border_color=t.ACCENT_BORDER)
        self.analysis = analysis
        self.grid_columnconfigure(0, weight=1)
        head = ctk.CTkFrame(self, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=18, pady=(14, 4))
        ctk.CTkLabel(head, text="✦  AI Root-Cause Summary", font=t.font(16, True),
                     text_color=t.ACCENT_HOVER).pack(side="left")
        label, colors = t.VERDICT[analysis.verdict]
        Badge(head, label, colors, width=120).pack(side="left", padx=12)
        if partial:
            Badge(head, "PARTIAL SCAN", t.WARN, width=110).pack(side="left")
        CopyButton(head, self.as_text(), "Copy Summary").pack(side="right")
        WrapLabel(self, analysis.summary, size=14).grid(row=1, column=0, sticky="ew", padx=18, pady=(2, 8))
        row = 2
        if show_steps and analysis.steps:
            panel = Card(self, border_color=t.ACCENT_BORDER, corner_radius=10)
            panel.grid(row=row, column=0, sticky="ew", padx=18, pady=(0, 8))
            panel.grid_columnconfigure(1, weight=1)
            ctk.CTkLabel(panel, text="Step-by-Step Recommended Solutions", font=t.font(13, True),
                         text_color=t.TEXT).grid(row=0, column=0, columnspan=2, sticky="w", padx=14, pady=(10, 4))
            for number, step in enumerate(analysis.steps, 1):
                Badge(panel, str(number), t.INFO, width=26).grid(row=number, column=0, sticky="n",
                                                                 padx=(14, 10), pady=3)
                WrapLabel(panel, step, size=13, color=t.TEXT_2).grid(row=number, column=1, sticky="ew",
                                                                     padx=(0, 14), pady=3)
            primary = analysis.primary
            if primary and primary.fix_command:
                box = CommandBox(panel, primary.fix_command)
                box.grid(row=100, column=0, columnspan=2, sticky="ew", padx=14, pady=(8, 4))
                CopyButton(panel, primary.fix_command).grid(row=101, column=0, columnspan=2, sticky="e",
                                                            padx=14, pady=(0, 10))
            else:
                ctk.CTkFrame(panel, height=8, fg_color="transparent").grid(row=100, column=0)
            row += 1
        if show_steps and analysis.secondary:
            lines = "\n".join(f"• {d.title} ({d.severity.name.title()}): {d.cause}" for d in analysis.secondary)
            WrapLabel(self, "Also noted\n" + lines, size=12, color=t.TEXT_2).grid(
                row=row, column=0, sticky="ew", padx=18, pady=(0, 8))
            row += 1
        ctk.CTkLabel(self, text="Offline rule-based analysis  ·  Read-only: nothing on this PC was changed",
                     font=t.font(11), text_color=t.MUTED).grid(row=row, column=0, sticky="w", padx=18, pady=(0, 12))

    def as_text(self) -> str:
        steps = "\n".join(f"{n}. {s}" for n, s in enumerate(self.analysis.steps, 1))
        return f"{self.analysis.summary}\n\n{steps}".strip()


class StatTile(Card):
    def __init__(self, master, label: str, colors: tuple[str, str]):
        super().__init__(master)
        Badge(self, label, colors, width=80).pack(anchor="w", padx=16, pady=(14, 2))
        self.value = ctk.CTkLabel(self, text="–", font=t.font(30, True), text_color=t.TEXT)
        self.value.pack(anchor="w", padx=18, pady=(0, 10))
