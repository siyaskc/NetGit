"""Read-only White & Blue neumorphic visual Local Topology map and summary card."""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from core.topology import TopologyData, extract_topology

from . import theme as t
from .glass import GlassCard, draw_inset, draw_neu
from .widgets import Badge


class TopologyCanvas(QWidget):
    """Paints a horizontal read-only node path: This PC -> Adapter/VLAN -> Gateway -> Route Hops -> Internet."""

    def __init__(self, compact: bool = False, parent=None):
        super().__init__(parent)
        self.compact = compact
        self.data = TopologyData()
        self.setMinimumHeight(132 if compact else 156)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_topology(self, data: TopologyData) -> None:
        self.data = data
        self.update()

    def _nodes(self) -> list[tuple[str, str, str, str]]:
        d = self.data
        pc_sub = d.local_ip or "No IPv4"
        pc_badge = d.hostname[:18] or "This PC"
        adapter_title = d.adapter or "No Adapter"
        adapter_sub = f"VLAN {d.vlan}" if d.vlan else (d.subnet or "Untagged")
        gw_title = d.gateway or "No Gateway"
        gw_sub = d.gateway_mac or ("Isolated LAN" if not d.gateway else "Default route")
        replied = [h for h in d.hops if h.get("ip")]
        hop_title = f"{len(replied)} Hop(s)" if d.hops else "Route"
        hop_sub = str(replied[-1]["ip"]) if replied else (f"{len(d.routes)} route(s)" if d.routes else "Not traced")
        if d.internet_ok is True:
            inet_title, inet_sub, inet_tone = "Internet", (d.dns_servers[0] if d.dns_servers else "Reachable"), t.PASS[1]
        elif d.internet_ok is False:
            inet_title, inet_sub, inet_tone = "Internet", "Unreachable", t.FAIL[1]
        else:
            inet_title = "DNS / WAN"
            inet_sub = d.dns_servers[0] if d.dns_servers else "Not tested"
            inet_tone = t.ACCENT
        return [
            (pc_badge, pc_sub, "ENDPOINT", t.ACCENT),
            (adapter_title[:18], adapter_sub[:22], "INTERFACE", t.ACCENT_HOVER),
            (gw_title[:18], gw_sub[:22], "GATEWAY", t.PASS[1] if d.gateway else t.WARN[1]),
            (hop_title, hop_sub[:22], "PATH", t.ACCENT if replied else t.MUTED),
            (inet_title, inet_sub[:22], "UPLINK", inet_tone),
        ]

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        outer = QRectF(self.rect()).adjusted(2, 2, -2, -2)
        draw_inset(p, outer, radius=14.0, fill_top="#EDF2FA", fill_bottom="#F6FAFE")

        nodes = self._nodes()
        count = len(nodes)
        pad_x = 18.0
        gap = 18.0 if outer.width() > 620 else 10.0
        usable_w = max(outer.width() - pad_x * 2 - gap * (count - 1), count * 70.0)
        node_w = usable_w / count
        node_h = 74.0 if self.compact else 86.0
        y = outer.top() + (outer.height() - node_h - (22.0 if self.data.neighbors else 0.0)) / 2
        y = max(outer.top() + 12.0, y)
        cy = y + node_h / 2

        # Draw connecting links first
        effects = t.effects_enabled()
        for i in range(count - 1):
            x1 = outer.left() + pad_x + i * (node_w + gap) + node_w - 4
            x2 = outer.left() + pad_x + (i + 1) * (node_w + gap) + 4
            if effects:
                p.setPen(QPen(QColor(37, 99, 235, 55), 5.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                p.drawLine(QPointF(x1, cy), QPointF(x2, cy))
            p.setPen(QPen(QColor(t.ACCENT), 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawLine(QPointF(x1, cy), QPointF(x2, cy))
            # mid arrow dot
            mx = (x1 + x2) / 2
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(t.ACCENT))
            p.drawEllipse(QPointF(mx, cy), 3.0, 3.0)

        # Draw neumorphic node cards
        for i, (title, sub, tag, accent_hex) in enumerate(nodes):
            nx = outer.left() + pad_x + i * (node_w + gap)
            rect = QRectF(nx, y, node_w, node_h)
            draw_neu(p, rect.adjusted(-3, -3, 3, 3), radius=12.0, fill_top="#FFFFFF", fill_bottom="#F4F8FE",
                     elevation=3 if effects else 0, effects=effects)

            # top status accent bar inside node
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(accent_hex))
            p.drawRoundedRect(QRectF(rect.left() + 10, rect.top() + 8, min(28.0, rect.width() - 20), 3.0), 1.5, 1.5)

            p.setPen(QColor(t.MUTED))
            p.setFont(t.font(7.0, bold=True))
            p.drawText(QRectF(rect.left() + 10, rect.top() + 14, rect.width() - 20, 14),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, tag)

            p.setPen(QColor(t.TEXT))
            p.setFont(t.font(9.2 if not self.compact else 8.8, bold=True))
            p.drawText(QRectF(rect.left() + 10, rect.top() + 28, rect.width() - 20, 20),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, title)

            p.setPen(QColor(t.TEXT_2))
            p.setFont(t.font(8.0, mono=True))
            p.drawText(QRectF(rect.left() + 10, rect.top() + 48, rect.width() - 20, 18),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, sub)

        # Neighbor strip at the bottom of the diagram
        if self.data.neighbors:
            strip_y = y + node_h + 7.0
            summary = f"ARP Neighbors ({len(self.data.neighbors)}):  " + "   ·   ".join(
                f"{n.ip} ({n.mac})" for n in self.data.neighbors[:4]
            )
            if len(self.data.neighbors) > 4:
                summary += f"   +{len(self.data.neighbors) - 4} more"
            p.setPen(QColor(t.TEXT_2))
            p.setFont(t.font(8.2))
            p.drawText(QRectF(outer.left() + 14, strip_y, outer.width() - 28, 18),
                       Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, summary)
        p.end()


class TopologySummaryCard(GlassCard):
    """Compact read-only Local Topology visual summary shown inside Full 360° Scan results."""

    def __init__(self, app, parent=None):
        super().__init__(parent, radius=t.RADIUS, pad=12, fill_top="#FFFFFF", fill_bottom="#F5F9FF", elevation=6)
        self.app = app
        self._expanded = True
        col = QVBoxLayout(self)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(6)

        head = QHBoxLayout()
        title = QLabel("Local Topology & Route Summary")
        title.setFont(t.font(11, bold=True))
        title.setStyleSheet(f"color:{t.ACCENT_HOVER};")
        head.addWidget(title)
        self.gateway_badge = Badge("No gateway", t.SKIP)
        self.hops_badge = Badge("0 hops", t.INFO)
        self.neighbors_badge = Badge("0 neighbors", t.INFO)
        for b in (self.gateway_badge, self.hops_badge, self.neighbors_badge):
            head.addWidget(b)
        head.addStretch()
        self.open_button = QPushButton("Open Topology")
        self.open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_button.clicked.connect(lambda: app.show_page("topology"))
        head.addWidget(self.open_button)
        self.toggle_button = QPushButton("Hide map  ▴")
        self.toggle_button.setFlat(True)
        self.toggle_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_button.setStyleSheet(
            f"QPushButton {{ border:none; background:transparent; color:{t.ACCENT}; font-weight:700; min-height:22px; }}"
            f"QPushButton:hover {{ background:{t.HOVER}; border-radius:8px; }}"
        )
        self.toggle_button.clicked.connect(self._toggle)
        head.addWidget(self.toggle_button)
        col.addLayout(head)

        self.canvas = TopologyCanvas(compact=True)
        col.addWidget(self.canvas)

    def _toggle(self) -> None:
        self._expanded = not self._expanded
        self.canvas.setVisible(self._expanded)
        self.toggle_button.setText("Hide map  ▴" if self._expanded else "Show map  ▾")

    def update_from_report(self, report) -> None:
        data = extract_topology(report)
        self.canvas.set_topology(data)
        self.gateway_badge.set(
            f"GW {data.gateway}" if data.gateway else "No gateway",
            t.PASS if data.gateway else t.WARN,
        )
        replied = sum(1 for h in data.hops if h.get("ip"))
        self.hops_badge.set(f"{replied} hop(s)" if data.hops else f"{len(data.routes)} route(s)", t.INFO)
        self.neighbors_badge.set(f"{len(data.neighbors)} ARP neighbor(s)", t.INFO)
