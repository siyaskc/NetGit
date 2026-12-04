"""Reusable widgets for forms and toolbars. Long lists are drawn by ui.feed."""
from __future__ import annotations

import tkinter

import customtkinter as ctk

from . import theme as t


class Card(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        options = {"fg_color": t.SURFACE, "border_color": t.BORDER, "border_width": 1, "corner_radius": 10}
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
    def __init__(self, master, text: str, colors: tuple[str, str], width: int = 56):
        super().__init__(master, text=text, fg_color=colors[0], text_color=colors[1], corner_radius=10,
                         font=t.font(10, True), width=width, height=20)

    def set(self, text: str, colors: tuple[str, str]):
        self.configure(text=text, fg_color=colors[0], text_color=colors[1])


def primary_button(master, text, command, width=140, **kwargs):
    return ctk.CTkButton(master, text=text, command=command, width=width, height=34, corner_radius=7,
                         fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER, text_color=t.SURFACE,
                         text_color_disabled="#DBEAFE", font=t.font(12, True), **kwargs)


def secondary_button(master, text, command, width=110, height=34, **kwargs):
    return ctk.CTkButton(master, text=text, command=command, width=width, height=height, corner_radius=7,
                         fg_color=t.SURFACE, hover_color=t.SUBTLE, text_color=t.TEXT,
                         border_width=1, border_color=t.BORDER_STRONG, font=t.font(12, True), **kwargs)


def entry(master, placeholder="", width=200):
    return ctk.CTkEntry(master, placeholder_text=placeholder, width=width, height=34, corner_radius=7,
                        fg_color=t.SURFACE, border_color=t.BORDER_STRONG, border_width=1,
                        text_color=t.TEXT, placeholder_text_color=t.MUTED, font=t.font(12))


def textbox(master, height=160, mono=True):
    return ctk.CTkTextbox(master, height=height, fg_color=t.BG, border_color=t.BORDER, border_width=1,
                          text_color=t.TEXT, corner_radius=8, font=t.font(12, mono=mono), wrap="word")


def set_text(box: ctk.CTkTextbox, content: str) -> None:
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("1.0", content)
    box.configure(state="disabled")


def option_menu(master, values, width=110, **kwargs):
    return ctk.CTkOptionMenu(
        master, values=values, width=width, height=34, corner_radius=7, fg_color=t.SUBTLE,
        button_color=t.BORDER, button_hover_color=t.BORDER_STRONG, text_color=t.TEXT, font=t.font(12),
        dropdown_font=t.font(12), dropdown_fg_color=t.SURFACE, dropdown_text_color=t.TEXT,
        dropdown_hover_color=t.SUBTLE, **kwargs)
