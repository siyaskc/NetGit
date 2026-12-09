"""Dedicated Topology view: visual Gateway/Hop/Neighbor map and split Network Path vs Topology sections."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QHBoxLayout, QHeaderView, QLabel, QPushButton, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout)

from core import profiles
from core.topology import extract_topology, format_topology_text

from . import theme as t
from .glass import GlassCard
from .nmap_page import TREE_QSS
from .page_base import Page
from .results import wrap_label
from .topology_widget import TopologyCanvas
from .widgets import Badge, primary, set_clipboard


class TopologyPage(Page):
    title = "Topology"
    subtitle = "Split Networking route trace and Local Topology ARP neighbors & gateway mapping (read-only)"

    def __init__(self, app, key=""):
        super().__init__(app, key)
        top = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        top_col = QVBoxLayout(top)
        top_col.setContentsMargins(0, 0, 0, 0)
        top_col.setSpacing(8)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.summary_label = QLabel("Run a Topology & Path scan (or Full 360° Scan) to populate gateway, hops, and neighbors.")
        self.summary_label.setStyleSheet(f"color:{t.TEXT_2};")
        bar.addWidget(self.summary_label, 1)
        self.anonymize = QCheckBox("Anonymize copy")
        self.anonymize.setChecked(True)
        self.anonymize.setCursor(Qt.CursorShape.PointingHandCursor)
        bar.addWidget(self.anonymize)
        self.copy_button = QPushButton("Copy Topology")
        self.copy_button.clicked.connect(self.copy_summary)
        bar.addWidget(self.copy_button)
        self.scan_button = primary(QPushButton("Run Topology Scan"))
        self.scan_button.clicked.connect(self.run_topology_scan)
        bar.addWidget(self.scan_button)
        top_col.addLayout(bar)

        self.canvas = TopologyCanvas(compact=False)
        top_col.addWidget(self.canvas)
        self.root.addWidget(top)

        # Split 2-column diagnostic sections: Networking Path vs Local Topology & ARP Neighbors
        split = QHBoxLayout()
        split.setSpacing(6)

        # Left section: Networking — Path, Routes & Hops
        self.network_card = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        ncol = QVBoxLayout(self.network_card)
        ncol.setContentsMargins(0, 0, 0, 0)
        ncol.setSpacing(6)
        nhead = QHBoxLayout()
        ntitle = QLabel("Networking · Path & Hops")
        ntitle.setFont(t.font(11, bold=True))
        nhead.addWidget(ntitle)
        nhead.addStretch()
        self.path_badge = Badge("READY", t.INFO)
        nhead.addWidget(self.path_badge)
        ncol.addLayout(nhead)
        self.path_meta = wrap_label("Interface, subnet, MTU, and hop trace appear after scanning.", 9.0, t.TEXT_2)
        ncol.addWidget(self.path_meta)
        self.hops_tree = QTreeWidget()
        self.hops_tree.setHeaderLabels(["Hop / Prefix", "Address / Next Hop", "Metric / RTT"])
        self.hops_tree.setAlternatingRowColors(True)
        self.hops_tree.setRootIsDecorated(False)
        self.hops_tree.setStyleSheet(TREE_QSS)
        h_hdr = self.hops_tree.header()
        h_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        h_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        h_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        ncol.addWidget(self.hops_tree, 1)
        split.addWidget(self.network_card, 1)

        # Right section: Topology — Gateway, VLAN & ARP Neighbors
        self.topology_card = GlassCard(radius=t.RADIUS, pad=12, elevation=6)
        tcol = QVBoxLayout(self.topology_card)
        tcol.setContentsMargins(0, 0, 0, 0)
        tcol.setSpacing(6)
        thead = QHBoxLayout()
        ttitle = QLabel("Topology · Neighbors & VLAN")
        ttitle.setFont(t.font(11, bold=True))
        thead.addWidget(ttitle)
        thead.addStretch()
        self.neighbor_badge = Badge("0 NEIGHBORS", t.INFO)
        thead.addWidget(self.neighbor_badge)
        tcol.addLayout(thead)
        self.topo_meta = wrap_label("Gateway MAC, VLAN ID, and discovered ARP neighbors appear after scanning.", 9.0, t.TEXT_2)
        tcol.addWidget(self.topo_meta)
        self.neighbors_tree = QTreeWidget()
        self.neighbors_tree.setHeaderLabels(["IP Address", "MAC Address", "Role", "State"])
        self.neighbors_tree.setAlternatingRowColors(True)
        self.neighbors_tree.setRootIsDecorated(False)
        self.neighbors_tree.setStyleSheet(TREE_QSS)
        n_hdr = self.neighbors_tree.header()
        n_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        n_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        n_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        n_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        tcol.addWidget(self.neighbors_tree, 1)
        split.addWidget(self.topology_card, 1)

        self.root.addLayout(split, 1)
        self.on_report()

    def run_topology_scan(self) -> None:
        self.app.show_page("scan")
        scan = self.app.pages["scan"]
        scan.card.select(profiles.PRESETS["topology"][1])
        self.app.start_scan()

    def copy_summary(self) -> None:
        data = extract_topology(self.app.report, anonymize=self.anonymize.isChecked())
        set_clipboard(format_topology_text(data))
        self.summary_label.setText(
            "Copied anonymized topology summary." if data.anonymized else "Copied raw topology summary."
        )

    def on_show(self) -> None:
        self.on_report()

    def on_report(self) -> None:
        report = self.app.report
        data = extract_topology(report)
        self.canvas.set_topology(data)
        self.hops_tree.clear()
        self.neighbors_tree.clear()

        if report is None:
            self.path_badge.set("READY", t.SKIP)
            self.neighbor_badge.set("0 NEIGHBORS", t.SKIP)
            return

        self.summary_label.setText(
            f"Adapter {data.adapter or 'None'}  ·  Subnet {data.subnet or 'n/a'}  ·  "
            f"Gateway {data.gateway or 'none'}"
        )
        mtu_res = report.get("mtu")
        mtu_txt = mtu_res.summary if mtu_res else "MTU not checked in this profile"
        self.path_meta.setText(f"Adapter: {data.adapter or 'None'} ({data.local_ip or 'no IP'})  ·  {mtu_txt}")

        for route in data.routes:
            QTreeWidgetItem(self.hops_tree, [
                f"Route {route.get('prefix') or '-'}",
                str(route.get("next_hop") or "on-link"),
                f"metric {route.get('metric', 0)}",
            ])
        for hop in data.hops:
            ms = f"{hop['avg_ms']} ms" if hop.get("avg_ms") is not None else "timeout"
            QTreeWidgetItem(self.hops_tree, [
                f"Hop {hop['hop']}",
                str(hop.get("ip") or "* (no reply)"),
                ms,
            ])
        if self.hops_tree.topLevelItemCount() == 0:
            QTreeWidgetItem(self.hops_tree, ["–", "No hops or routes recorded in this scan", ""])

        replied = sum(1 for h in data.hops if h.get("ip"))
        self.path_badge.set(f"{replied} HOPS" if data.hops else f"{len(data.routes)} ROUTES", t.INFO)

        vlan_txt = f"VLAN {data.vlan}" if data.vlan else "Untagged"
        self.topo_meta.setText(
            f"Gateway: {data.gateway or 'none'}"
            + (f" ({data.gateway_mac})" if data.gateway_mac else "")
            + f"  ·  {vlan_txt}  ·  DNS: {', '.join(data.dns_servers) or 'none'}"
        )
        for n in data.neighbors:
            QTreeWidgetItem(self.neighbors_tree, [n.ip, n.mac, n.role, n.state])
        if self.neighbors_tree.topLevelItemCount() == 0:
            QTreeWidgetItem(self.neighbors_tree, ["–", "No ARP neighbors discovered", "", ""])
        self.neighbor_badge.set(f"{len(data.neighbors)} NEIGHBOR(S)", t.PASS if data.neighbors else t.INFO)
