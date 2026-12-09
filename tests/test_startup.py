"""Start-up cost: heavy modules stay out of the cold-start path, the build lists what is loaded by name, and the
Qt shell paints quickly."""
import ast
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path

import build
from qtui.pages import PAGE_SPECS

ROOT = Path(__file__).resolve().parent.parent
PROBE = """
import sys
sys.path.insert(0, {root!r})
import qtui.main_window
heavy = [m for m in ({names}) if m in sys.modules]
print(",".join(heavy))
"""
DEFERRED = ("reportlab", "qtui.nmap_page", "qtui.wireshark_page", "qtui.assistant_page", "qtui.connectors_page",
            "qtui.export_page", "qtui.compare_page", "qtui.watch_page", "qtui.scan_page",
            "qtui.dashboard_page", "qtui.topology_page", "qtui.topology_widget", "qtui.bot",
            "core.ai_agent", "engine.nmap_tool", "engine.wireshark_tool")
STARTUP_LIMIT_S = 5.0          # about 0.5 s on a laptop; the margin is for shared CI runners


class LazyImports(unittest.TestCase):
    def test_importing_the_main_window_does_not_load_pages_or_exporters(self):
        code = PROBE.format(root=str(ROOT), names=", ".join(repr(n) for n in DEFERRED))
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
        done = subprocess.run([sys.executable, "-I", "-c", code], cwd=ROOT, capture_output=True, text=True,
                              timeout=60, env=env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "", f"loaded at start-up: {done.stdout}")

    def test_page_table_matches_real_classes(self):
        import importlib
        for key, (module, name) in PAGE_SPECS.items():
            self.assertTrue(hasattr(importlib.import_module(module), name), key)

    def test_build_declares_every_lazily_imported_page(self):
        args = build.pyinstaller_args("linux")
        hidden = {args[i + 1] for i, a in enumerate(args) if a == "--hidden-import"}
        for module, _ in PAGE_SPECS.values():
            self.assertIn(module, hidden)

    def test_pages_module_is_import_free(self):
        tree = ast.parse((ROOT / "qtui" / "pages.py").read_text(encoding="utf-8"))
        self.assertEqual([n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
                          if getattr(n, "module", "") != "__future__"], [])


class BundleSize(unittest.TestCase):
    def test_excluded_packages_are_never_imported_by_the_source(self):
        imported = set()
        for folder in ("core", "engine", "qtui"):
            for path in (ROOT / folder).rglob("*.py"):
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if isinstance(node, ast.Import):
                        imported |= {a.name.split(".")[0] for a in node.names}
                    elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                        imported.add(node.module.split(".")[0])
        for path in (ROOT / "app.py", ROOT / "cli.py"):
            imported |= {n.module.split(".")[0] for n in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                         if isinstance(n, ast.ImportFrom) and n.module}
        self.assertEqual(sorted(imported & set(build.EXCLUDES)), [])

    def test_excludes_are_passed_to_pyinstaller(self):
        for target in ("windows", "linux"):
            args = build.pyinstaller_args(target)
            excluded = {args[i + 1] for i, a in enumerate(args) if a == "--exclude-module"}
            self.assertEqual(excluded, set(build.EXCLUDES))
        for needed in ("ssl", "ctypes", "json", "ipaddress", "xml", "PIL", "reportlab", "PySide6"):
            self.assertNotIn(needed, build.EXCLUDES)


@unittest.skipUnless(os.environ.get("QT_QPA_PLATFORM") or True, "")
class ColdStart(unittest.TestCase):
    def test_window_builds_and_paints_quickly(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        import tempfile
        from core.connectors import ConfigStore
        from tests.fakes import FakeProtector, FakeRunner
        from qtui.app import create_application
        app = create_application()
        from qtui.main_window import NetGitWindow
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        started = time.perf_counter()
        window = NetGitWindow(runner=FakeRunner(), automation=False,
                              store=ConfigStore(Path(folder.name) / "config.json", FakeProtector()))
        self.addCleanup(window.close)
        window.show()
        app.processEvents()
        cold = time.perf_counter() - started
        self.assertLess(cold, STARTUP_LIMIT_S, f"start-up is slow: {cold:.2f} s")
        # timers cannot fire before the event loop ran a while: nothing was probed or requested before the window
        self.assertFalse(window.info_ready)
        self.assertEqual(list(window.pages), ["dashboard"])


if __name__ == "__main__":
    unittest.main()
