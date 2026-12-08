"""Import-free table of pages: key -> (module, class). Pages load on first visit; build.py reads this for hidden imports."""
from __future__ import annotations

PAGE_SPECS = {
    "dashboard": ("qtui.page_base", "PlaceholderPage"),
    "scan": ("qtui.page_base", "PlaceholderPage"),
    "watch": ("qtui.page_base", "PlaceholderPage"),
    "compare": ("qtui.page_base", "PlaceholderPage"),
    "assistant": ("qtui.page_base", "PlaceholderPage"),
    "nmap": ("qtui.page_base", "PlaceholderPage"),
    "wireshark": ("qtui.page_base", "PlaceholderPage"),
    "connectors": ("qtui.page_base", "PlaceholderPage"),
    "export": ("qtui.page_base", "PlaceholderPage"),
}
TITLES = {"dashboard": "Dashboard", "scan": "Full 360° Scan", "watch": "Watch Mode", "compare": "Compare PCs",
          "assistant": "AI Assistant", "nmap": "Nmap Scanner", "wireshark": "Wireshark / TShark",
          "connectors": "API Connectors", "export": "Export & Reports"}
