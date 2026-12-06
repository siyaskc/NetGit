"""Light enterprise palette, typography and status styles. No dark mode."""
from __future__ import annotations

import sys

import customtkinter as ctk

BG = "#F8FAFC"
SURFACE = "#FFFFFF"
SUBTLE = "#F1F5F9"
HOVER = "#F5F7FA"
SHADOW = "#EDF1F6"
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
           "inconclusive": ("INCONCLUSIVE", SKIP), "scoped": ("NO ISSUES IN SCOPE", INFO)}

_WIN = sys.platform == "win32"
FAMILY = "Segoe UI" if _WIN else "DejaVu Sans"
SEMIBOLD = "Segoe UI Semibold" if _WIN else "DejaVu Sans"
MONO = "Consolas" if _WIN else "DejaVu Sans Mono"


def face(weight: str = "regular", mono: bool = False) -> tuple[str, str]:
    """(family, tk weight) for 'regular', 'semibold' or 'bold'."""
    if mono:
        return MONO, "normal"
    if weight == "semibold":
        # Segoe UI Semibold is its own family; other platforms fall back to bold
        return SEMIBOLD, "normal" if _WIN else "bold"
    return FAMILY, "bold" if weight == "bold" else "normal"


def font(size: int = 13, bold: bool = False, mono: bool = False) -> ctk.CTkFont:
    family, weight = face("semibold" if bold else "regular", mono)
    return ctk.CTkFont(family=family, size=size, weight=weight)


def apply() -> None:
    ctk.set_appearance_mode("Light")
    ctk.set_default_color_theme("blue")
