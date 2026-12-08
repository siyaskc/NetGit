"""White-first glass palette and typography for the Qt interface. Light only."""
from __future__ import annotations

import os
import sys

from PySide6.QtGui import QColor, QFont

BG = "#F8FAFC"
MIST = "#EEF2FF"
SURFACE = "#FFFFFF"
SUBTLE = "#EEF3FC"
HOVER = "#EAF1FE"
BORDER = "#E0E8F6"
BORDER_STRONG = "#C7D3EA"
EDGE_LIGHT = "#FFFFFF"           # specular highlight (top / left)
EDGE_DARK = "#CAD6EE"
PANEL = "#F3F6FE"
ACCENT_SOFT = "#DBEAFE"
INDIGO = "#E0E7FF"
TEXT = "#0F172A"
TEXT_2 = "#475569"
MUTED = "#5B6B80"
ACCENT = "#2563EB"
ACCENT_HOVER = "#1D4ED8"
ACCENT_BORDER = "#BFDBFE"

PASS = ("#DCFCE7", "#166534")
WARN = ("#FEF3C7", "#92400E")
FAIL = ("#FEE2E2", "#991B1B")
INFO = ("#DBEAFE", "#1E40AF")
SKIP = ("#F1F5F9", "#475569")
STATUS = {"PASS": PASS, "WARN": WARN, "FAIL": FAIL, "INFO": INFO, "SKIP": SKIP}
VERDICT = {"healthy": ("HEALTHY", PASS), "attention": ("NEEDS ATTENTION", WARN),
           "degraded": ("DEGRADED", WARN), "critical": ("CRITICAL", FAIL),
           "inconclusive": ("INCONCLUSIVE", SKIP), "scoped": ("NO ISSUES IN SCOPE", INFO)}

RADIUS = 16
RADIUS_HERO = 20
RADIUS_PILL = 14
SHADOW = 10                      # px of room every glass card reserves for its soft elevation
WIDE_RAIL = 1180                 # window width at which the summary rail shows

WINDOWS = sys.platform == "win32"
FAMILIES = ["Segoe UI Variable Text", "Segoe UI", "Inter", "Noto Sans", "DejaVu Sans"]
MONO = ["Cascadia Mono", "Consolas", "DejaVu Sans Mono", "monospace"]


def effects_enabled() -> bool:
    """False when NETGIT_NO_EFFECTS=1: no ambient glow, no animation, flat cards."""
    return os.environ.get("NETGIT_NO_EFFECTS", "") not in ("1", "true", "yes")


def font(size: float = 10, bold: bool = False, mono: bool = False) -> QFont:
    f = QFont()
    f.setFamilies(MONO if mono else FAMILIES)
    f.setPointSizeF(size)
    f.setWeight(QFont.Weight.DemiBold if bold else QFont.Weight.Normal)
    f.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    return f


def qcolor(value: str, alpha: int = 255) -> QColor:
    c = QColor(value)
    c.setAlpha(alpha)
    return c


def stylesheet() -> str:
    """Global QSS: only plain controls; the glass surfaces paint themselves."""
    return f"""
    QWidget {{ color: {TEXT}; }}
    QToolTip {{ background: {SURFACE}; color: {TEXT}; border: 1px solid {BORDER_STRONG}; padding: 4px 6px; }}
    QLineEdit {{ background: {SURFACE}; border: 1px solid {BORDER_STRONG}; border-radius: 17px; padding: 0 14px;
                 min-height: 32px; selection-background-color: {ACCENT}; selection-color: white; }}
    QLineEdit:focus {{ border: 1px solid {ACCENT}; }}
    QPushButton {{ background: {SURFACE}; border: 1px solid {BORDER_STRONG}; border-radius: 10px; padding: 0 14px;
                   min-height: 32px; font-weight: 600; }}
    QPushButton:hover {{ background: {HOVER}; }}
    QPushButton:pressed {{ background: {ACCENT_SOFT}; }}
    QPushButton:disabled {{ color: {MUTED}; background: {SUBTLE}; border-color: {BORDER}; }}
    QPushButton[primary="true"] {{ background: {ACCENT}; color: white; border: 1px solid {ACCENT_HOVER}; }}
    QPushButton[primary="true"]:hover {{ background: {ACCENT_HOVER}; }}
    QPushButton[primary="true"]:disabled {{ background: #93B4F5; border-color: #93B4F5; color: white; }}
    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: {BORDER_STRONG}; border-radius: 4px; min-height: 30px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
    """
