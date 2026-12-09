"""Starts the Qt application."""
from __future__ import annotations

import sys


def create_application(argv=None):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication

    from . import theme as t
    QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication.instance() or QApplication(argv or sys.argv)
    app.setApplicationName("NetGit")
    if not isinstance(app.style(), t.NetGitStyle):
        app.setStyle(t.NetGitStyle())    # crisp light-neumorphic Fusion controls on Windows 10/11 and Linux
    app.setPalette(t.light_palette())
    app.setFont(t.font(9.5))
    app.setStyleSheet(t.stylesheet())
    return app


def main(argv=None) -> int:
    from core import instance
    app = create_application(argv)
    from .main_window import NetGitWindow
    instance.announce()
    window = NetGitWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
