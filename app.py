"""NetGit desktop application entry point.

    python app.py
"""
from __future__ import annotations

import sys


def main() -> int:
    try:
        from ui.main_window import NetGitApp
    except ImportError as exc:
        print(f"Missing dependency ({exc}). Run: pip install -r requirements.txt", file=sys.stderr)
        return 1
    NetGitApp().mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
