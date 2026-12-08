"""Which module and class build each page. Kept import-free so build.py can read it without Tk installed."""

# (module, class) per page. Pages are imported by name the first time they are opened, which PyInstaller
# cannot see, so build.py lists these modules as hidden imports.
VIEW_SPECS = {
    "dashboard": ("ui.views.dashboard", "DashboardView"), "scan": ("ui.views.scan", "ScanView"),
    "watch": ("ui.views.watch", "WatchView"), "compare": ("ui.views.compare", "CompareView"),
    "assistant": ("ui.ai_assistant_tab", "AssistantView"), "nmap": ("ui.nmap_view", "NmapView"),
    "wireshark": ("ui.wireshark_view", "WiresharkView"), "connectors": ("ui.connectors_view", "ConnectorsView"),
    "export": ("ui.views.export", "ExportView"),
}
