"""Checks that keep the build script, installer and workflows consistent."""
import re
import unittest
from pathlib import Path

import build
from core import __version__

ROOT = Path(__file__).resolve().parent.parent


class Packaging(unittest.TestCase):
    def test_pyinstaller_flags(self):
        args = build.pyinstaller_args()
        for flag in ("--onefile", "--noconsole", "--uac-admin", "--icon", "--collect-all"):
            self.assertIn(flag, args)
        self.assertEqual(build.SETUP.name, "NetGit-Setup-v2.0.exe")
        self.assertIn(f'#define ShortVersion "{build.SHORT_VERSION}"',
                      (ROOT / "installer.iss").read_text(encoding="utf-8"))

    def test_installer_script(self):
        script = (ROOT / "installer.iss").read_text(encoding="utf-8")
        self.assertIn("LicenseFile=LICENSE_AND_PRIVACY.txt", script)
        self.assertIn(f'#define AppVersion "{__version__}"', script)
        for name in ("{group}", "{autodesktop}", "OutputBaseFilename=NetGit-Setup-v{#ShortVersion}"):
            self.assertIn(name, script)

    def test_license_is_plain_ascii(self):
        (ROOT / "LICENSE_AND_PRIVACY.txt").read_bytes().decode("ascii")

    def test_workflows_are_manual_only(self):
        for path in (ROOT / ".github" / "workflows").glob("*.yml"):
            text = path.read_text(encoding="utf-8")
            self.assertIn("workflow_dispatch", text, path.name)
            self.assertIsNone(re.search(r"^\s*(push|pull_request|schedule):", text, re.M), path.name)
            self.assertIsNone(re.search(r"^on:\s*\[", text, re.M), path.name)


if __name__ == "__main__":
    unittest.main()
