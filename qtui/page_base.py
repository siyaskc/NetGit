"""Base class for pages: a title block and a content area."""
from __future__ import annotations

from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from . import theme as t
from .pages import TITLES


class Page(QWidget):
    title = ""
    subtitle = ""

    def __init__(self, app, key: str = ""):
        super().__init__()
        self.app = app
        self.key = key
        self.setAutoFillBackground(False)
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(8, 6, 8, 0)
        self.root.setSpacing(6)
        heading = QLabel(self.title or TITLES.get(key, ""))
        heading.setFont(t.font(17, bold=True))
        self.heading = heading
        self.root.addWidget(heading)
        if self.subtitle:
            sub = QLabel(self.subtitle)
            sub.setStyleSheet(f"color:{t.MUTED}")
            self.root.addWidget(sub)

    def on_show(self) -> None:
        """The page became visible."""

    def on_report(self) -> None:
        """A new scan report is available."""


class PlaceholderPage(Page):
    """Used for pages that are not ported yet."""

    def __init__(self, app, key: str = ""):
        super().__init__(app, key)
        note = QLabel("This page is being ported to the new interface.")
        note.setStyleSheet(f"color:{t.MUTED}")
        self.root.addWidget(note)
        self.root.addStretch()
