"""Light enterprise palette, typography and status styles. No dark mode."""
from __future__ import annotations

import sys

import customtkinter as ctk

BG = "#F8FAFC"
SURFACE = "#FFFFFF"
SUBTLE = "#F1F5F9"
BORDER = "#E2E8F0"
BORDER_STRONG = "#CBD5E1"
TEXT = "#0F172A"
TEXT_2 = "#475569"
MUTED = "#64748B"
ACCENT = "#2563EB"
ACCENT_HOVER = "#1D4ED8"
ACCENT_SOFT = "#EFF6FF"
ACCENT_BORDER = "#BFDBFE"

# (background, text)
PASS = ("#DCFCE7", "#166534")
WARN = ("#FEF3C7", "#92400E")
FAIL = ("#FEE2E2", "#991B1B")
INFO = ("#DBEAFE", "#1E40AF")
SKIP = ("#F1F5F9", "#475569")

STATUS = {"PASS": PASS, "WARN": WARN, "FAIL": FAIL, "INFO": INFO, "SKIP": SKIP}
VERDICT = {"healthy": ("HEALTHY", PASS), "attention": ("NEEDS ATTENTION", WARN),
           "degraded": ("DEGRADED", WARN), "critical": ("CRITICAL", FAIL),
           "inconclusive": ("INCONCLUSIVE", SKIP)}

FAMILY = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
MONO = "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono"


def font(size: int = 13, bold: bool = False, mono: bool = False) -> ctk.CTkFont:
    return ctk.CTkFont(family=MONO if mono else FAMILY, size=size, weight="bold" if bold else "normal")


def apply() -> None:
    ctk.set_appearance_mode("Light")
    ctk.set_default_color_theme("blue")
