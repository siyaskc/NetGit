"""Reusable widgets for forms and toolbars. Long lists are drawn by ui.feed."""
from __future__ import annotations

import tkinter

import customtkinter as ctk

from .. import theme as t
from .circular_progress import CircularProgress  # noqa: F401  (re-exported with the other widgets)


class Card(ctk.CTkFrame):
    """A frosted glass panel: near-white fill, blue-tinted edge and a bright inner highlight along the top."""

    def __init__(self, master, **kwargs):
        options = {"fg_color": t.GLASS, "border_color": t.GLASS_EDGE_DARK, "border_width": 1,
                   "corner_radius": t.RADIUS}
        options.update(kwargs)
        super().__init__(master, **options)
        if options["fg_color"] == t.GLASS:
            shine = tkinter.Frame(self, bg=t.GLASS_HI, height=1, bd=0, highlightthickness=0)
            shine.place(x=t.RADIUS, y=1, relwidth=1, width=-2 * t.RADIUS, height=1)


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


class Progress(ctk.CTkProgressBar):
    """Thin progress bar that shows nothing at zero (CustomTkinter draws a stray dot)."""

    def __init__(self, master, **kwargs):
        super().__init__(master, height=6, corner_radius=3, fg_color=t.SUBTLE, progress_color=t.SUBTLE, **kwargs)
        self.set(0)

    def set(self, value, *args, **kwargs):
        super().set(value, *args, **kwargs)
        color = t.ACCENT if value > 0.001 else t.SUBTLE
        if self.cget("progress_color") != color:
            self.configure(progress_color=color)


class Segmented(ctk.CTkSegmentedButton):
    """Segmented control with one look everywhere: blue selection, white text on it."""

    def __init__(self, master, values, command=None, width=96, **kwargs):
        super().__init__(master, values=list(values), command=command, height=32, font=t.font(12, True),
                         fg_color=t.SUBTLE, selected_color=t.ACCENT, selected_hover_color=t.ACCENT_HOVER,
                         unselected_color=t.SUBTLE, unselected_hover_color=t.BORDER, text_color=t.TEXT,
                         **kwargs)
        for button in self._buttons_dict.values():
            button.configure(width=width)

    def set(self, value, from_variable_callback=False, from_button_callback=False):
        super().set(value, from_variable_callback, False)
        for name, button in self._buttons_dict.items():
            button.configure(text_color=t.SURFACE if name == value else t.TEXT)
        if from_button_callback and self._command is not None:
            self._command(value)


def primary_button(master, text, command, width=140, **kwargs):
    return ctk.CTkButton(master, text=text, command=command, width=width, height=34, corner_radius=7,
                         fg_color=t.ACCENT, hover_color=t.ACCENT_HOVER, text_color=t.SURFACE,
                         border_width=1, border_color="#5B8DF0", text_color_disabled="#DBEAFE",
                         font=t.font(12, True), **kwargs)


def secondary_button(master, text, command, width=110, height=34, **kwargs):
    return ctk.CTkButton(master, text=text, command=command, width=width, height=height, corner_radius=7,
                         fg_color=t.GLASS, hover_color=t.HOVER, text_color=t.TEXT,
                         border_width=1, border_color=t.BORDER_STRONG, font=t.font(12, True), **kwargs)


def entry(master, placeholder="", width=200):
    return ctk.CTkEntry(master, placeholder_text=placeholder, width=width, height=34, corner_radius=7,
                        fg_color=t.GLASS, border_color=t.BORDER_STRONG, border_width=1,
                        text_color=t.TEXT, placeholder_text_color=t.MUTED, font=t.font(12))


def textbox(master, height=160, mono=True):
    return ctk.CTkTextbox(master, height=height, fg_color=t.GLASS, border_color=t.GLASS_EDGE_DARK, border_width=1,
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
