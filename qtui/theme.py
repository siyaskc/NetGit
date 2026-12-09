"""White and Royal Blue neumorphic palette, typography, light QPalette, and crisp QProxyStyle controls."""
from __future__ import annotations

import os
import sys

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPalette, QPen
from PySide6.QtWidgets import QProxyStyle, QStyle

BG = "#F4F7FB"
MIST = "#EEF2FF"
SURFACE = "#FFFFFF"
SUBTLE = "#E9EFF7"
HOVER = "#EAF1FE"
BORDER = "#DCE6F4"
BORDER_STRONG = "#C5D3E8"
EDGE_LIGHT = "#FFFFFF"           # top-left neumorphic highlight
EDGE_DARK = "#CFDBEE"            # bottom-right cool neumorphic rim
PANEL = "#F4F7FB"
NEU_SHADOW = "#CBD7E9"
NEU_RECESS = "#E9EFF7"
ACCENT_SOFT = "#DBEAFE"
INDIGO = "#E0E7FF"
TEXT = "#0F172A"
TEXT_2 = "#475569"
MUTED = "#505E73"
ACCENT = "#2563EB"
ACCENT_HOVER = "#1D4ED8"
ACCENT_BORDER = "#BFDBFE"

PASS = ("#DCFCE7", "#166534")
WARN = ("#FEF3C7", "#92400E")
FAIL = ("#FEE2E2", "#991B1B")
INFO = ("#DBEAFE", "#1E3A8A")
SKIP = ("#F1F5F9", "#475569")
STATUS = {"PASS": PASS, "WARN": WARN, "FAIL": FAIL, "INFO": INFO, "SKIP": SKIP}
VERDICT = {"healthy": ("HEALTHY", PASS), "attention": ("NEEDS ATTENTION", WARN),
           "degraded": ("DEGRADED", WARN), "critical": ("CRITICAL", FAIL),
           "inconclusive": ("INCONCLUSIVE", SKIP), "scoped": ("NO ISSUES IN SCOPE", INFO)}

RADIUS = 16
RADIUS_HERO = 20
RADIUS_PILL = 14
SHADOW = 10                      # px of room every neumorphic card reserves for its soft elevation
WIDE_RAIL = 1180                 # window width at which the summary rail shows

WINDOWS = sys.platform == "win32"
FAMILIES = ["Segoe UI Variable Text", "Segoe UI", "Inter", "Noto Sans", "DejaVu Sans"]
MONO = ["Cascadia Mono", "Consolas", "DejaVu Sans Mono", "monospace"]


def effects_enabled() -> bool:
    """False when NETGIT_NO_EFFECTS=1: no ambient glow, no animation, flat cards."""
    return os.environ.get("NETGIT_NO_EFFECTS", "") not in ("1", "true", "yes")


def reduced_motion() -> bool:
    """True when animations should stay still (NETGIT_NO_EFFECTS=1 or NETGIT_REDUCED_MOTION=1)."""
    return not effects_enabled() or os.environ.get("NETGIT_REDUCED_MOTION", "") in ("1", "true", "yes")


def qt_text(label: str) -> str:
    """Escape ampersands so Qt widgets never render '&' as an underline mnemonic."""
    return label.replace("&", "&&")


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


def light_palette() -> QPalette:
    """Explicit light palette so OS dark themes (e.g. Windows 11 Dark Mode) never tint native controls dark."""
    pal = QPalette()
    roles = (
        (QPalette.ColorRole.Window, BG),
        (QPalette.ColorRole.WindowText, TEXT),
        (QPalette.ColorRole.Base, SURFACE),
        (QPalette.ColorRole.AlternateBase, BG),
        (QPalette.ColorRole.ToolTipBase, SURFACE),
        (QPalette.ColorRole.ToolTipText, TEXT),
        (QPalette.ColorRole.Text, TEXT),
        (QPalette.ColorRole.Button, BG),
        (QPalette.ColorRole.ButtonText, TEXT),
        (QPalette.ColorRole.BrightText, SURFACE),
        (QPalette.ColorRole.Highlight, ACCENT),
        (QPalette.ColorRole.HighlightedText, SURFACE),
        (QPalette.ColorRole.Link, ACCENT),
        (QPalette.ColorRole.LinkVisited, ACCENT_HOVER),
        (QPalette.ColorRole.Light, EDGE_LIGHT),
        (QPalette.ColorRole.Midlight, SUBTLE),
        (QPalette.ColorRole.Mid, BORDER_STRONG),
        (QPalette.ColorRole.Dark, "#94A3B8"),
        (QPalette.ColorRole.PlaceholderText, "#64748B"),
    )
    for role, hex_color in roles:
        pal.setColor(role, QColor(hex_color))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor(MUTED))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor(MUTED))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.WindowText, QColor(MUTED))
    return pal


class NetGitStyle(QProxyStyle):
    """Fusion-backed style that paints crisp light-neumorphic checkboxes, menu checks, and dropdown chevrons."""

    def __init__(self):
        super().__init__("Fusion")

    def pixelMetric(self, metric, option=None, widget=None):
        if metric in (QStyle.PixelMetric.PM_IndicatorWidth, QStyle.PixelMetric.PM_IndicatorHeight):
            return 18
        if metric == QStyle.PixelMetric.PM_CheckBoxLabelSpacing:
            return 8
        return super().pixelMetric(metric, option, widget)

    def sizeFromContents(self, contents_type, option, size, widget=None):
        result = super().sizeFromContents(contents_type, option, size, widget)
        if contents_type == QStyle.ContentsType.CT_CheckBox:
            return QSize(result.width() + 2, max(result.height(), 24))
        if contents_type == QStyle.ContentsType.CT_ComboBox:
            return QSize(result.width() + 18, max(result.height(), 32))
        return result

    def drawComplexControl(self, control, option, painter: QPainter, widget=None):
        if control == QStyle.ComplexControl.CC_ComboBox:
            self._draw_combobox(option, painter, widget)
            return
        super().drawComplexControl(control, option, painter, widget)

    def _draw_combobox(self, option, p: QPainter, widget=None) -> None:
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(option.rect).adjusted(0.8, 0.8, -0.8, -0.8)
        state = option.state
        enabled = bool(state & QStyle.StateFlag.State_Enabled)
        hover = bool(state & QStyle.StateFlag.State_MouseOver)
        opened = bool(state & QStyle.StateFlag.State_On)
        focused = bool(state & QStyle.StateFlag.State_HasFocus)

        grad = QLinearGradient(r.topLeft(), r.bottomLeft())
        if not enabled:
            grad.setColorAt(0, QColor(SUBTLE))
            grad.setColorAt(1, QColor(SUBTLE))
        elif opened or focused:
            grad.setColorAt(0, QColor(SURFACE))
            grad.setColorAt(1, QColor("#F5F9FF"))
        elif hover:
            grad.setColorAt(0, QColor(SURFACE))
            grad.setColorAt(1, QColor(HOVER))
        else:
            grad.setColorAt(0, QColor(SURFACE))
            grad.setColorAt(1, QColor("#EFF4FB"))

        border = ACCENT if (opened or focused) and enabled else ("#93B4F5" if hover and enabled else BORDER_STRONG)
        p.setBrush(grad)
        p.setPen(QPen(QColor(border), 1.4 if (opened or focused) else 1.0))
        p.drawRoundedRect(r, 10.0, 10.0)
        if enabled and not opened:
            p.setPen(QPen(QColor(255, 255, 255, 210), 1.0))
            p.drawLine(QPointF(r.left() + 8, r.top() + 1.2), QPointF(r.right() - 8, r.top() + 1.2))

        # Crisp downward chevron on the right
        arrow_rect = self.subControlRect(QStyle.ComplexControl.CC_ComboBox, option,
                                         QStyle.SubControl.SC_ComboBoxArrow, widget)
        cx = arrow_rect.center().x() if arrow_rect.isValid() else r.right() - 14.0
        cy = r.center().y()
        chev_color = QColor(ACCENT if (hover or opened) and enabled else (TEXT_2 if enabled else MUTED))
        path = QPainterPath()
        path.moveTo(cx - 4.0, cy - 1.8)
        path.lineTo(cx, cy + 2.4)
        path.lineTo(cx + 4.0, cy - 1.8)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(chev_color, 1.7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.drawPath(path)
        p.restore()

    def drawPrimitive(self, element, option, painter: QPainter, widget=None):
        if element == QStyle.PrimitiveElement.PE_IndicatorCheckBox:
            self._draw_checkbox(option, painter)
            return
        if element == QStyle.PrimitiveElement.PE_IndicatorMenuCheckMark:
            self._draw_checkmark(QRectF(option.rect), painter, QColor(ACCENT), stroke=1.8)
            return
        if element == QStyle.PrimitiveElement.PE_IndicatorArrowDown:
            self._draw_chevron(option, painter)
            return
        super().drawPrimitive(element, option, painter, widget)

    def _draw_checkbox(self, option, p: QPainter) -> None:
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        box = QRectF(option.rect).adjusted(1.0, 1.0, -1.0, -1.0)
        side = min(box.width(), box.height())
        box = QRectF(box.center().x() - side / 2, box.center().y() - side / 2, side, side)
        state = option.state
        enabled = bool(state & QStyle.StateFlag.State_Enabled)
        checked = bool(state & QStyle.StateFlag.State_On)
        mixed = bool(state & QStyle.StateFlag.State_NoChange)
        hover = bool(state & QStyle.StateFlag.State_MouseOver)
        focused = bool(state & QStyle.StateFlag.State_HasFocus)

        if checked or mixed:
            top = "#93B4F5" if not enabled else ("#2563EB" if hover else "#3B82F6")
            bottom = "#93B4F5" if not enabled else ("#1D4ED8" if hover else "#2563EB")
            grad = QLinearGradient(box.topLeft(), box.bottomRight())
            grad.setColorAt(0, QColor(top))
            grad.setColorAt(1, QColor(bottom))
            p.setBrush(grad)
            p.setPen(QPen(QColor("#93B4F5" if not enabled else ACCENT_HOVER), 1.2))
            p.drawRoundedRect(box, 5.2, 5.2)
            if enabled:
                inner = box.adjusted(1.0, 1.0, -1.0, -1.0)
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.setPen(QPen(QColor(255, 255, 255, 95), 1.0))
                p.drawRoundedRect(inner, 4.2, 4.2)
            if mixed:
                p.setPen(QPen(QColor("#FFFFFF"), 2.1, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                y = box.center().y()
                p.drawLine(QPointF(box.left() + side * 0.26, y), QPointF(box.right() - side * 0.26, y))
            else:
                self._draw_checkmark(box, p, QColor("#FFFFFF"), stroke=2.2)
        else:
            grad = QLinearGradient(box.topLeft(), box.bottomRight())
            grad.setColorAt(0, QColor("#EEF3FA" if enabled else "#F1F5F9"))
            grad.setColorAt(1, QColor("#FFFFFF" if enabled else "#F8FAFC"))
            p.setBrush(grad)
            border = ACCENT if (hover or focused) and enabled else ("#AEBFD8" if enabled else "#CBD5E1")
            p.setPen(QPen(QColor(border), 1.35))
            p.drawRoundedRect(box, 5.2, 5.2)
            if enabled:
                # crisp soft neumorphic inner top-left shadow & bottom-right highlight
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.setPen(QPen(QColor(175, 193, 220, 105), 1.0))
                p.drawLine(QPointF(box.left() + 3.0, box.top() + 1.2),
                           QPointF(box.right() - 3.0, box.top() + 1.2))
        p.restore()

    @staticmethod
    def _draw_checkmark(box: QRectF, p: QPainter, color: QColor, stroke: float = 2.1) -> None:
        w, h = box.width(), box.height()
        path = QPainterPath()
        path.moveTo(box.left() + w * 0.24, box.top() + h * 0.53)
        path.lineTo(box.left() + w * 0.43, box.top() + h * 0.72)
        path.lineTo(box.left() + w * 0.76, box.top() + h * 0.30)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(color, stroke, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.drawPath(path)

    @staticmethod
    def _draw_chevron(option, p: QPainter) -> None:
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(option.rect)
        cx, cy = r.center().x(), r.center().y()
        hover = bool(option.state & QStyle.StateFlag.State_MouseOver)
        enabled = bool(option.state & QStyle.StateFlag.State_Enabled)
        color = QColor(ACCENT if (hover and enabled) else (TEXT_2 if enabled else MUTED))
        path = QPainterPath()
        path.moveTo(cx - 4.0, cy - 1.8)
        path.lineTo(cx, cy + 2.4)
        path.lineTo(cx + 4.0, cy - 1.8)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(color, 1.7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        p.drawPath(path)
        p.restore()


def pill_qss(checked: bool = False, min_height: int = 26, radius: int = 13, padding: str = "0 14px") -> str:
    """Shared neumorphic pill styling for preset, mode, tab, and filter selectors."""
    if checked:
        return (
            f"QPushButton {{ border-radius:{radius}px; min-height:{min_height}px; padding:{padding}; font-weight:600; "
            f"background:qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #3B82F6, stop:1 {ACCENT}); "
            f"color:#FFFFFF; border:1px solid {ACCENT_HOVER}; }}"
            f"QPushButton:hover {{ background:{ACCENT_HOVER}; }}"
        )
    return (
        f"QPushButton {{ border-radius:{radius}px; min-height:{min_height}px; padding:{padding}; font-weight:600; "
        f"background:qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #FFFFFF, stop:1 #EFF4FB); "
        f"color:{TEXT_2}; border:1px solid {BORDER_STRONG}; }}"
        f"QPushButton:hover {{ background:{HOVER}; border-color:{ACCENT_BORDER}; color:{ACCENT_HOVER}; }}"
    )


def segmented_qss(min_height: int = 26, radius: int = 13, padding: str = "0 14px") -> str:
    """Checkable pill QSS used by segmented tabs and scan result filters."""
    return (
        f"QPushButton {{ border-radius:{radius}px; min-height:{min_height}px; padding:{padding}; font-weight:600; "
        f"background:qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #FFFFFF, stop:1 #EFF4FB); "
        f"color:{TEXT_2}; border:1px solid {BORDER_STRONG}; }}"
        f"QPushButton:hover {{ background:{HOVER}; border-color:{ACCENT_BORDER}; color:{ACCENT_HOVER}; }}"
        f"QPushButton:checked {{ background:qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #3B82F6, stop:1 {ACCENT}); "
        f"color:#FFFFFF; border:1px solid {ACCENT_HOVER}; }}"
        f"QPushButton:checked:hover {{ background:{ACCENT_HOVER}; }}"
    )


def stylesheet() -> str:
    """Global QSS for plain Qt controls; cards paint their own neumorphic surfaces."""
    return f"""
    QWidget {{ color: {TEXT}; }}
    QToolTip {{ background: {SURFACE}; color: {TEXT}; border: 1px solid {BORDER_STRONG};
                border-radius: 6px; padding: 4px 8px; }}
    QLineEdit {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #F3F7FC, stop:0.25 #FFFFFF, stop:1 #FFFFFF);
        color: {TEXT};
        border: 1px solid {BORDER_STRONG};
        border-top: 1.4px solid #BACAE0;
        border-radius: 15px;
        padding: 0 14px;
        min-height: 32px;
        selection-background-color: {ACCENT};
        selection-color: white;
    }}
    QLineEdit:focus {{ border: 1.5px solid {ACCENT}; background: {SURFACE}; }}
    QLineEdit:disabled {{ background: {SUBTLE}; color: {MUTED}; border-color: {BORDER}; }}
    QPushButton {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #FFFFFF, stop:1 #EFF4FB);
        color: {TEXT};
        border: 1px solid {BORDER_STRONG};
        border-bottom: 1.5px solid #B6C6DF;
        border-radius: 11px;
        padding: 0 14px;
        min-height: 32px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #FFFFFF, stop:1 {HOVER});
        border-color: #93B4F5;
        color: {ACCENT_HOVER};
    }}
    QPushButton:pressed {{
        background: {SUBTLE};
        border-top: 1.5px solid #B6C6DF;
        border-bottom: 1px solid {BORDER_STRONG};
    }}
    QPushButton:disabled {{ color: {MUTED}; background: {SUBTLE}; border-color: {BORDER}; }}
    QPushButton[primary="true"] {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #3B82F6, stop:1 {ACCENT});
        color: white;
        border: 1px solid {ACCENT_HOVER};
    }}
    QPushButton[primary="true"]:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 {ACCENT}, stop:1 {ACCENT_HOVER});
        color: white;
    }}
    QPushButton[primary="true"]:pressed {{ background: {ACCENT_HOVER}; color: white; }}
    QPushButton[primary="true"]:disabled {{ background: #93B4F5; border-color: #93B4F5; color: white; }}
    QComboBox QAbstractItemView {{
        background: {SURFACE};
        color: {TEXT};
        border: 1px solid {BORDER_STRONG};
        border-radius: 10px;
        padding: 4px;
        selection-background-color: {ACCENT_SOFT};
        selection-color: {ACCENT_HOVER};
        outline: 0;
    }}
    QMenu {{
        background: {SURFACE};
        color: {TEXT};
        border: 1px solid {BORDER_STRONG};
        border-radius: 10px;
        padding: 5px;
    }}
    QMenu::item {{ padding: 6px 24px 6px 12px; border-radius: 6px; }}
    QMenu::item:selected {{ background: {HOVER}; color: {ACCENT_HOVER}; }}
    QMenu::separator {{ height: 1px; background: {BORDER}; margin: 4px 8px; }}
    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: {BORDER_STRONG}; border-radius: 4px; min-height: 30px; }}
    QScrollBar::handle:vertical:hover {{ background: #9BB0D0; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
    """
