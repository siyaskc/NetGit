"""Start-up cost: heavy modules stay out of the cold-start path, build lists hidden imports, and bridge initializes fast."""
import ast
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import build

ROOT = Path(__file__).resolve().parent.parent
PROBE = """
import sys
sys.path.insert(0, {root!r})
import webui.app
heavy = [m for m in ({names}) if m in sys.modules]
print(",".join(heavy))
"""
DEFERRED = ("reportlab", "webview", "webui.bridge", "core.ai_agent", "engine.nmap_tool", "engine.wireshark_tool")
STARTUP_LIMIT_S = 5.0


class LazyImports(unittest.TestCase):
    def test_importing_webui_app_does_not_load_heavy_modules(self):
        code = PROBE.format(root=str(ROOT), names=", ".join(repr(n) for n in DEFERRED))
        done = subprocess.run([sys.executable, "-I", "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "", f"loaded at start-up: {done.stdout}")

    def test_build_declares_webui_hidden_imports_and_assets(self):
        for target in ("windows", "linux"):
            args = build.pyinstaller_args(target)
            hidden = {args[i + 1] for i, a in enumerate(args) if a == "--hidden-import"}
            for mod in ("webview", "webui.app", "webui.paths", "webui.bridge"):
                self.assertIn(mod, hidden)
            data_vals = [args[i + 1] for i, a in enumerate(args) if a == "--add-data"]
            self.assertTrue(any("webui" in v and "assets" in v for v in data_vals))

    def test_paths_module_is_stdlib_only(self):
        tree = ast.parse((ROOT / "webui" / "paths.py").read_text(encoding="utf-8"))
        mods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module.split(".")[0])
        self.assertTrue(mods <= {"__future__", "os", "sys", "pathlib"})


class BundleSize(unittest.TestCase):
    def test_excluded_packages_are_never_imported_by_the_source(self):
        imported = set()
        for folder in ("core", "engine", "webui"):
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
        for needed in ("ssl", "ctypes", "json", "ipaddress", "xml", "PIL", "reportlab", "webview", "gi"):
            self.assertNotIn(needed, build.EXCLUDES)
        for dropped in ("PySide6", "customtkinter", "PyQt5", "PyQt6"):
            self.assertIn(dropped, build.EXCLUDES)


class ColdStart(unittest.TestCase):
    def test_bridge_initial_state_is_fast_and_non_blocking(self):
        from core.connectors import ConfigStore
        from tests.fakes import FakeProtector, FakeRunner
        from webui.bridge import NetGitBridge

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        started = time.perf_counter()
        bridge = NetGitBridge(
            runner=FakeRunner(),
            automation=False,
            store=ConfigStore(Path(folder.name) / "config.json", FakeProtector()),
        )
        self.addCleanup(bridge.shutdown)
        init = bridge.get_initial_state()
        cold = time.perf_counter() - started
        self.assertLess(cold, STARTUP_LIMIT_S, f"start-up is slow: {cold:.2f} s")
        self.assertEqual(init["app_name"], "NetGit")
        self.assertEqual(init["version"], "5.2.6")
        self.assertIsNone(bridge._snapshot)


if __name__ == "__main__":
    unittest.main()
