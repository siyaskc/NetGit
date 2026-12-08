"""Dashboard: hero, KPI tiles, AI root-cause summary, top findings and the summary rail."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget

from core.summary import metrics

from . import theme as t
from .glass import GlassCard
from .page_base import Page
from .results import Banner, Kpis, ResultCard, SectionLabel, wrap_label
from .scan_page import ResultsList
from .widgets import primary

RAIL_WIDTH = 280


class SummaryRail(GlassCard):
    """Result distribution, key metrics and the two follow-up actions."""

    def __init__(self, app, parent=None):
        super().__init__(parent, radius=t.RADIUS_HERO, pad=14, fill_top="#FFFFFF", fill_bottom="#F4F7FE")
        self.app = app
        self.setFixedWidth(RAIL_WIDTH + 2 * t.SHADOW)
        col = QVBoxLayout(self)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(6)
        col.addWidget(SectionLabel("Summary"))
        self.bars: dict[str, QProgressBar] = {}
        self.counts: dict[str, QLabel] = {}
        for name in ("PASS", "WARN", "FAIL", "INFO", "SKIP"):
            row = QHBoxLayout()
            label = QLabel(name.title())
            label.setFixedWidth(44)
            label.setStyleSheet(f"color:{t.TEXT_2}")
            bar = QProgressBar()
            bar.setRange(0, 1000)
            bar.setTextVisible(False)
            bar.setFixedHeight(8)
            bar.setStyleSheet(f"QProgressBar {{ background:{t.ACCENT_SOFT}; border:none; border-radius:4px; }} "
                              f"QProgressBar::chunk {{ background:{t.STATUS[name][1]}; border-radius:4px; }}")
            count = QLabel("0")
            count.setFixedWidth(26)
            count.setAlignment(Qt.AlignmentFlag.AlignRight)
            count.setFont(t.font(9.5, bold=True))
            row.addWidget(label)
            row.addWidget(bar, 1)
            row.addWidget(count)
            col.addLayout(row)
            self.bars[name], self.counts[name] = bar, count
        col.addWidget(SectionLabel("Key metrics"))
        self.metric_labels: dict[str, QLabel] = {}
        for name in ("Latency", "DNS health", "Open ports", "TLS status"):
            row = QHBoxLayout()
            row.setContentsMargins(10, 4, 10, 4)
            pill = QWidget()
            pill.setObjectName("metric")
            pill.setStyleSheet(f"QWidget#metric {{ background:{t.SUBTLE}; border-radius:12px; }}")
            inner = QHBoxLayout(pill)
            inner.setContentsMargins(12, 5, 12, 5)
            cap = QLabel(name)
            cap.setStyleSheet(f"color:{t.TEXT_2}; background:transparent;")
            value = QLabel("-")
            value.setFont(t.font(9.5, bold=True))
            value.setStyleSheet("background:transparent;")
            inner.addWidget(cap)
            inner.addStretch()
            inner.addWidget(value)
            col.addWidget(pill)
            self.metric_labels[name] = value
        col.addStretch()
        self.ask_button = primary(QPushButton("Ask AI Assistant"))
        self.ask_button.clicked.connect(lambda: app.show_page("assistant"))
        self.export_button = QPushButton("Export Report")
        self.export_button.clicked.connect(lambda: app.show_page("export"))
        col.addWidget(self.ask_button)
        col.addWidget(self.export_button)

    def update_report(self, report) -> None:
        counts = report.counts() if report else {}
        total = max(sum(counts.get(k, 0) for k in self.bars), 1)
        for name, bar in self.bars.items():
            bar.setValue(int(1000 * counts.get(name, 0) / total))
            self.counts[name].setText(str(counts.get(name, 0)))
        for name, value in metrics(report).items():
            self.metric_labels[name].setText(value)


class DashboardPage(Page):
    title = "Dashboard"
    subtitle = "Network health at a glance"

    def __init__(self, app, key=""):
        super().__init__(app, key)
        body = QHBoxLayout()
        body.setSpacing(4)
        left = QVBoxLayout()
        left.setSpacing(4)
        hero = GlassCard(radius=t.RADIUS_HERO, pad=14, fill_top="#F6F9FF", fill_bottom="#EAF1FE", elevation=6)
        row = QHBoxLayout(hero)
        row.setContentsMargins(0, 0, 0, 0)
        text = QVBoxLayout()
        title = QLabel("AI Network Troubleshooting Assistant")
        title.setFont(t.font(12, bold=True))
        text.addWidget(title)
        text.addWidget(wrap_label("Checks cable to cloud: adapter, IP, gateway, firewall, services, uptime, DNS, proxy "
                                  "and VPN. Pick networking and security modules on the Scan page. Nothing changes "
                                  "your settings.", 9.5, t.TEXT_2))
        row.addLayout(text, 1)
        self.run_button = primary(QPushButton("Run Scan"))
        self.run_button.clicked.connect(app.run_from_header)
        profile = QPushButton("Scan Profile")
        profile.clicked.connect(lambda: app.show_page("scan"))
        row.addWidget(self.run_button)
        row.addWidget(profile)
        left.addWidget(hero)
        self.kpis = Kpis()
        left.addWidget(self.kpis)
        self.list = ResultsList()
        left.addWidget(self.list, 1)
        body.addLayout(left, 1)
        self.rail = SummaryRail(app)
        body.addWidget(self.rail, 0, Qt.AlignmentFlag.AlignTop)
        self.root.addLayout(body, 1)
        self.on_report()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.rail.setVisible(self.width() >= t.WIDE_RAIL - 280)      # collapses on narrow windows

    def on_report(self) -> None:
        report, analysis = self.app.report, self.app.analysis
        self.rail.update_report(report)
        self.kpis.set_counts(report.counts() if report else None)
        if not report:
            note = QLabel("No scan yet. Run a Full 360° Scan to get an AI root-cause summary.")
            note.setAlignment(Qt.AlignmentFlag.AlignCenter)
            note.setStyleSheet(f"color:{t.MUTED}; padding:30px;")
            self.list.set_widgets([note])
            return
        issues = [r for r in report.results if r.status.value in ("FAIL", "WARN")]
        issues.sort(key=lambda r: r.status.value != "FAIL")
        widgets = [Banner(analysis, show_steps=False, partial=report.cancelled),
                   SectionLabel("Top findings" if issues else "No failed or warning checks")]
        widgets += [ResultCard(r) for r in issues[:5]]
        self.list.set_widgets(widgets)
