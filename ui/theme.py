"""Light "liquid glass" palette, typography and status styles. No dark mode.

Tk cannot blend widgets with what is behind them, so glass is built from opaque, pre-blended tints:
a cool base, near-white frosted surfaces, light top/left edges against darker bottom/right edges, a
white inner highlight and a soft blue-grey shadow. Opaque layers also keep scrolling fast.
"""
from __future__ import annotations

import sys

import customtkinter as ctk

BG = "#F8FAFC"
SURFACE = "#FFFFFF"
SUBTLE = "#EEF3FC"          # recessed glass wells, unselected segments, progress tracks
HOVER = "#EAF1FE"
SHADOW = "#E6ECF8"          # soft blue-grey depth under glass
SHADOW_FAR = "#EFF3FB"      # outer, fainter shadow ring
BORDER = "#E0E8F6"
BORDER_STRONG = "#C7D3EA"

# glass surfaces
GLASS = "#FDFEFF"           # frosted card fill (a hair of blue over white)
GLASS_HI = "#FFFFFF"        # inner top/left highlight
GLASS_EDGE_LIGHT = "#E6EDFA"    # top and left edges catch light
GLASS_EDGE_DARK = "#CAD6EE"     # bottom and right edges fall into shadow
GLASS_HOVER = "#F4F8FF"
GLASS_PANEL = "#F2F6FE"     # sidebar and header: frosted blue-tinted panels
GLASS_ACCENT = "#DBEAFE"    # selected state
GLASS_INDIGO = "#E0E7FF"    # secondary tint
MIST = "#EEF2FF"            # cool periwinkle mist: rail and header tint, hero backdrop
AURORA = ("#E0E7FF", "#DBEAFE", "#EDE9FE")  # soft light behind the first screen of a page
RADIUS = 16                 # cards
RADIUS_HERO = 20            # hero banner, side rail, header bar
RADIUS_PILL = 14            # pills and active navigation item
TEXT = "#0F172A"
TEXT_2 = "#475569"
MUTED = "#5B6B80"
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
