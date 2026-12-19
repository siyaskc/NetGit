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
        for flag in ("--onefile", "--noconsole", "--icon"):
            self.assertIn(flag, args)
        self.assertNotIn("--uac-admin", args)
        self.assertNotIn("--collect-all", args)
        self.assertIn("--onedir", build.pyinstaller_args(onedir=True))
        self.assertTrue(any("webui" in a for a in args if "assets" in a))
        self.assertEqual(build.SETUP.name, f"NetGit-Setup-v{__version__}.exe")
        self.assertEqual(build.LINUX_NAME, "netgit-linux-x86_64")

    def test_installer_script(self):
        script = (ROOT / "installer.iss").read_text(encoding="utf-8")
        self.assertIn("LicenseFile=LICENSE_AND_PRIVACY.txt", script)
        self.assertIn(f'#define AppVersion "{__version__}"', script)
        self.assertIn("PrivilegesRequired=admin", script)
        self.assertIn("runasoriginaluser", script)
        self.assertIn("UninstallDisplayName={#AppName}", script)
        for name in ("{group}", "{autodesktop}", "OutputBaseFilename=NetGit-Setup-v{#AppVersion}"):
            self.assertIn(name, script)

    def test_license_is_plain_ascii(self):
        (ROOT / "LICENSE_AND_PRIVACY.txt").read_bytes().decode("ascii")

    def test_workflows_are_manual_only(self):
        for path in (ROOT / ".github" / "workflows").glob("*.yml"):
            text = path.read_text(encoding="utf-8")
            self.assertIn("workflow_dispatch", text, path.name)
            self.assertIsNone(re.search(r"^\s*(push|pull_request|schedule):", text, re.M), path.name)
            self.assertIsNone(re.search(r"^on:\s*\[", text, re.M), path.name)

    def test_installer_closes_a_running_netgit_during_upgrades(self):
        from core import instance
        script = (ROOT / "installer.iss").read_text(encoding="utf-8")
        self.assertIn(f"AppMutex={instance.MUTEX_NAME}", script)
        for line in ("CloseApplications=yes", "RestartApplications=no", "CloseApplicationsFilter={#AppExe}"):
            self.assertIn(line, script)
        self.assertIn("instance.announce()", (ROOT / "webui" / "app.py").read_text(encoding="utf-8"))

    def test_mutex_is_a_harmless_no_op_off_windows(self):
        from unittest import mock
        from core import instance
        with mock.patch.object(instance, "_handle", None), mock.patch("sys.platform", "linux"):
            self.assertFalse(instance.announce())

    def test_linux_build_has_no_windows_only_flags(self):
        args = build.pyinstaller_args("linux")
        self.assertEqual(args[args.index("--name") + 1], "netgit-linux-x86_64")
        for flag in ("--uac-admin", "--noconsole", "--version-file"):
            self.assertNotIn(flag, args)
        self.assertIn("--onefile", args)
        hidden = {args[i + 1] for i, a in enumerate(args) if a == "--hidden-import"}
        self.assertNotIn("PIL._tkinter_finder", hidden)
        self.assertIn("webui.bridge", hidden)
        self.assertIn("webui.browser_server", hidden)
        self.assertIn("core.endpoint_check", hidden)
        self.assertIn("webview.platforms.gtk", hidden)
        data_args = [args[i + 1] for i, a in enumerate(args) if a == "--add-data"]
        self.assertTrue(any("endpoint_check" in d for d in data_args))
        self.assertNotIn("--uac-admin", build.pyinstaller_args("windows"))

    def test_linux_spec_excludes_host_cxx_runtime_libraries(self):
        sample_entries = [
            ("libstdc++.so.6", "/usr/lib/x86_64-linux-gnu/libstdc++.so.6", "BINARY"),
            ("nested/libstdc++.so.6.0.30", "/usr/lib/libstdc++.so.6.0.30", "BINARY"),
            ("libgcc_s.so.1", "/lib/x86_64-linux-gnu/libgcc_s.so.1", "BINARY"),
            ("libwebkit2gtk-4.1.so.0", "/usr/lib/libwebkit2gtk-4.1.so.0", "BINARY"),
            ("libz.so.1", "/lib/libz.so.1", "BINARY"),
        ]
        filtered = build.filter_linux_binaries(sample_entries)
        self.assertEqual([e[0] for e in filtered], ["libwebkit2gtk-4.1.so.0", "libz.so.1"])

        spec_src = "a = Analysis(['app.py'])\npyz = PYZ(a.pure)\n"
        patched = build.patch_linux_spec(spec_src)
        self.assertIn("_NETGIT_EXCLUDED_LINUX_BINS", patched)
        self.assertEqual(build.patch_linux_spec(patched), patched)

        ns = {
            "Analysis": lambda *_a, **_k: type("A", (), {"pure": [], "binaries": list(sample_entries)})(),
            "PYZ": lambda *_a: None,
        }
        exec(compile(patched, "netgit-linux-x86_64.spec", "exec"), ns)
        self.assertEqual([e[0] for e in ns["a"].binaries], ["libwebkit2gtk-4.1.so.0", "libz.so.1"])

    def test_version_is_consistent_everywhere(self):
        self.assertEqual(__version__, "5.2.7")
        self.assertEqual(build.SETUP.name, f"NetGit-Setup-v{__version__}.exe")
        for name in ("README.md", "RELEASE_NOTES.md", "installer.iss"):
            self.assertIn(__version__, (ROOT / name).read_text(encoding="utf-8"), name)
        self.assertIn(f"Version {__version__.rsplit('.', 1)[0]}",
                      (ROOT / "LICENSE_AND_PRIVACY.txt").read_text(encoding="ascii"))
        for name in ("README.md", "installer.iss", "build.py"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertNotIn("v3.0", text, name)
            self.assertNotIn("ShortVersion", text, name)

    def test_release_workflow_is_least_privilege_and_covers_all_artifacts(self):
        text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        top, jobs = text.split("\njobs:\n", 1)
        self.assertIn("permissions:\n  contents: read", top)
        self.assertIn("default: false", top)
        self.assertEqual(text.count("contents: write"), 1)
        publish = jobs[jobs.index("\n  publish:"):]
        self.assertIn("contents: write", publish)
        self.assertNotIn("write-all", text)
        self.assertNotIn("id-token", text)
        for needle in ("NetGit-Setup-v", "netgit.exe", "netgit-linux-x86_64", "SHA256SUMS.txt", "build.py --linux",
                       "--self-test", "sha256sum --check", "ubuntu-22.04", "windows-latest", "persist-credentials: false"):
            self.assertIn(needle, text, needle)
        for job in ("build-windows:", "build-linux:", "checksums:", "publish:"):
            self.assertIn(job, jobs)
        self.assertIn("if: ${{ inputs.publish_release }}", publish)

    def test_every_release_file_goes_into_the_checksum_list(self):
        text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        listing = text[text.index("--checksums"):text.index("--out release/SHA256SUMS.txt")]
        for name in ("NetGit-Setup-v*.exe", "netgit.exe", "netgit-linux-x86_64"):
            self.assertIn(name, listing)
        publish = text[text.index("gh release create"):]
        for name in ("NetGit-Setup-v*.exe", "release/netgit.exe", "release/netgit-linux-x86_64", "SHA256SUMS.txt"):
            self.assertIn(name, publish)


class Licensing(unittest.TestCase):
    def test_open_source_licensing_material_ships(self):
        for name in ("licenses/LGPL-3.0.txt", "licenses/GPL-3.0.txt", "THIRD_PARTY_NOTICES.txt"):
            self.assertTrue((ROOT / name).is_file(), name)
        notices = (ROOT / "THIRD_PARTY_NOTICES.txt").read_text(encoding="ascii")
        self.assertIn("pywebview", notices)
        self.assertIn("LGPL", notices)
        args = build.pyinstaller_args()
        self.assertTrue(any("THIRD_PARTY_NOTICES.txt" in a for a in args))
        script = (ROOT / "installer.iss").read_text(encoding="utf-8")
        self.assertIn("dist\\netgit\\*", script)
        self.assertIn("THIRD_PARTY_NOTICES.txt", script)

    def test_only_free_pywebview_ui_is_required(self):
        reqs = (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
        self.assertIn("pywebview", reqs)
        self.assertNotIn("customtkinter", reqs)
        self.assertNotIn("pyside", reqs)
        self.assertNotIn("pyqt", reqs)


if __name__ == "__main__":
    unittest.main()
