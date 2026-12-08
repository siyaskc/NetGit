"""Start-up cost: heavy modules stay out of the cold-start path, and the build lists what is loaded by name."""
import ast
import subprocess
import sys
import unittest
from pathlib import Path

import build
from ui.pages import VIEW_SPECS

ROOT = Path(__file__).resolve().parent.parent
PROBE = """
import sys
sys.path.insert(0, {root!r})
import ui.main_window
heavy = [m for m in ({names}) if m in sys.modules]
print(",".join(heavy))
"""
DEFERRED = ("reportlab", "ui.nmap_view", "ui.wireshark_view", "ui.ai_assistant_tab", "ui.connectors_view",
            "ui.verify_dialog", "ui.views.export", "ui.views.compare", "ui.views.watch", "ui.views.scan",
            "ui.views.dashboard", "core.ai_agent", "engine.nmap_tool", "engine.wireshark_tool")


class LazyImports(unittest.TestCase):
    def test_importing_the_main_window_does_not_load_pages_or_exporters(self):
        code = PROBE.format(root=str(ROOT), names=", ".join(repr(n) for n in DEFERRED))
        done = subprocess.run([sys.executable, "-I", "-c", code], cwd=ROOT, capture_output=True, text=True,
                              timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "", f"loaded at start-up: {done.stdout}")

    def test_page_table_matches_real_classes(self):
        import importlib
        for key, (module, name) in VIEW_SPECS.items():
            self.assertTrue(hasattr(importlib.import_module(module), name), key)

    def test_build_declares_every_lazily_imported_page(self):
        args = build.pyinstaller_args("linux")
        hidden = {args[i + 1] for i, a in enumerate(args) if a == "--hidden-import"}
        for module, _ in VIEW_SPECS.values():
            self.assertIn(module, hidden)

    def test_pages_module_is_import_free(self):
        tree = ast.parse((ROOT / "ui" / "pages.py").read_text(encoding="utf-8"))
        self.assertEqual([n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))], [])


class BundleSize(unittest.TestCase):
    def test_excluded_packages_are_never_imported_by_the_source(self):
        imported = set()
        for folder in ("core", "engine", "ui"):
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
        for needed in ("tkinter", "ssl", "ctypes", "json", "ipaddress", "xml", "PIL", "reportlab", "customtkinter"):
            self.assertNotIn(needed, build.EXCLUDES)


class Caching(unittest.TestCase):
    def test_glass_tiles_are_computed_once_per_style(self):
        from ui import paint, theme as t
        paint.corner_tiles.cache_clear()
        key = (12, t.GLASS, (t.GLASS_EDGE_LIGHT, t.GLASS_EDGE_DARK, t.GLASS_EDGE_DARK, t.GLASS_EDGE_LIGHT), 1, t.BG, 2)
        first = paint.corner_tiles(*key)
        self.assertIs(paint.corner_tiles(*key), first)
        self.assertEqual(paint.corner_tiles.cache_info().hits, 1)
        self.assertEqual(len(first), 4)


if __name__ == "__main__":
    unittest.main()
