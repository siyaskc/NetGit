"""Import-free table of pages: key -> (module, class). Pages load on first visit; build.py reads this for hidden imports."""
from __future__ import annotations

PAGE_SPECS = {
    "dashboard": ("qtui.dashboard_page", "DashboardPage"),
    "scan": ("qtui.scan_page", "ScanPage"),
    "topology": ("qtui.topology_page", "TopologyPage"),
    "watch": ("qtui.watch_page", "WatchPage"),
    "compare": ("qtui.compare_page", "ComparePage"),
    "assistant": ("qtui.assistant_page", "AssistantPage"),
    "nmap": ("qtui.nmap_page", "NmapPage"),
    "wireshark": ("qtui.wireshark_page", "WiresharkPage"),
    "connectors": ("qtui.connectors_page", "ConnectorsPage"),
    "export": ("qtui.export_page", "ExportPage"),
}
TITLES = {"dashboard": "Dashboard", "scan": "Full 360° Scan", "topology": "Topology", "watch": "Watch Mode",
          "compare": "Compare PCs", "assistant": "AI Assistant", "nmap": "Nmap Scanner",
          "wireshark": "Wireshark / TShark", "connectors": "API Connectors", "export": "Export & Reports"}
