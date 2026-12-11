"""Build NetGit (pywebview + bundled local HTML/CSS/JS) into executables.

    python build.py              Windows: generate icons and build dist/netgit.exe (portable, one file)
    python build.py --installer  Windows: also build the one-folder app and compile Output/NetGit-Setup-v<version>.exe
                                 (needs Inno Setup).
    python build.py --linux      Linux x86-64: build dist/netgit-linux-x86_64 (default on Linux)
    python build.py --icon-only  only generate assets/netgit.ico and assets/netgit.png
    python build.py --checksums FILE... --out SHA256SUMS.txt   write the release checksum list
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

from core import __app_name__, __version__

ROOT = Path(__file__).resolve().parent
ICON = ROOT / "assets" / "netgit.ico"
PNG_ICON = ROOT / "assets" / "netgit.png"
WEB_ASSETS = ROOT / "webui" / "assets"
WORK = ROOT / "build"
EXE = ROOT / "dist" / "netgit.exe"
FOLDER = ROOT / "dist" / "netgit"
LINUX_NAME = "netgit-linux-x86_64"
LINUX_BIN = ROOT / "dist" / LINUX_NAME
SETUP = ROOT / "Output" / f"NetGit-Setup-v{__version__}.exe"


def make_icon(path: Path = ICON) -> Path:
    """Write the 3-node NetGit mark as a Windows .ico and a 128x128 PNG icon."""
    from core.logo import draw_logo, save_ico
    save_ico(path)
    draw_logo(128).save(path.with_suffix(".png"), format="PNG")
    return path


def version_file() -> Path:
    """Windows file properties shown on the Details tab of netgit.exe."""
    numbers = tuple(int(p) for p in (__version__.split(".") + ["0"] * 4)[:4])
    strings = {
        "CompanyName": "Siyas (siyaskc)", "FileDescription": "NetGit Network Diagnostic Advisor",
        "FileVersion": __version__, "InternalName": "netgit", "OriginalFilename": "netgit.exe",
        "LegalCopyright": "Copyright (c) 2026 Siyas. All rights reserved.",
        "ProductName": __app_name__, "ProductVersion": __version__,
    }
    entries = ",".join(f"StringStruct({k!r},{v!r})" for k, v in strings.items())
    content = (
        f"VSVersionInfo(ffi=FixedFileInfo(filevers={numbers},prodvers={numbers}),"
        f"kids=[StringFileInfo([StringTable('040904B0',[{entries}])]),"
        "VarFileInfo([VarStruct('Translation',[1033,1200])])])"
    )
    WORK.mkdir(exist_ok=True)
    path = WORK / "version_info.txt"
    path.write_text(content, encoding="utf-8")
    return path


# Heavy / legacy GUI packages NetGit does not use anymore; stripped so builds stay lean and free-licensed.
EXCLUDES = (
    "numpy", "scipy", "pandas", "matplotlib", "IPython", "jupyter", "notebook", "pytest", "setuptools",
    "pkg_resources", "wheel", "pip", "distutils", "lib2to3", "pydoc_data", "test",
    "tkinter", "_tkinter", "customtkinter", "PyQt5", "PyQt6", "PySide2", "PySide6", "wx", "cv2", "sqlite3",
    "xmlrpc", "curses",
)

# C++ / compiler runtime libraries excluded from the Linux bundle so the binary binds against
# the host OS's newer libstdc++.so.6 (required for CXXABI_1.3.15+ / libwebkit2gtk-4.1 on Kali/Debian).
LINUX_EXCLUDED_BINS = ("libstdc++.so", "libgcc_s.so")


def is_excluded_linux_binary(entry_name: str) -> bool:
    """Return True when a PyInstaller binary TOC name belongs in LINUX_EXCLUDED_BINS."""
    base = os.path.basename(str(entry_name).replace("\\", "/")).lower()
    return any(base == prefix or base.startswith(f"{prefix}.") for prefix in LINUX_EXCLUDED_BINS)


def filter_linux_binaries(entries: list) -> list:
    """Strip host-incompatible C++ runtime libraries from a PyInstaller binary TOC list."""
    return [entry for entry in entries if not (entry and is_excluded_linux_binary(entry[0]))]


def patch_linux_spec(spec_text: str) -> str:
    """Filter stale build-runner C++ runtime libraries out of a generated Linux .spec file."""
    marker = "pyz = PYZ(a.pure)"
    if marker not in spec_text:
        raise ValueError(f"Expected {marker!r} in PyInstaller spec")
    if "_NETGIT_EXCLUDED_LINUX_BINS" in spec_text:
        return spec_text
    guard = (
        "_NETGIT_EXCLUDED_LINUX_BINS = ('libstdc++.so', 'libgcc_s.so')\n"
        "a.binaries = [\n"
        "    b for b in a.binaries\n"
        "    if not any(\n"
        "        os.path.basename(b[0].replace('\\\\', '/')).lower() == p\n"
        "        or os.path.basename(b[0].replace('\\\\', '/')).lower().startswith(p + '.')\n"
        "        for p in _NETGIT_EXCLUDED_LINUX_BINS\n"
        "    )\n"
        "]\n"
    )
    if "import os\n" not in spec_text:
        spec_text = "import os\n" + spec_text
    return spec_text.replace(marker, f"{guard}{marker}", 1)


def pyinstaller_args(target: str = "windows", onedir: bool = False) -> list[str]:
    sep = os.pathsep
    windows = target == "windows"
    platform_args = (["--noconsole", "--uac-admin", "--icon", str(ICON), "--version-file", str(version_file())]
                     if windows else [])
    hidden_imports = [
        "webview", "bottle", "proxy_tools", "webui.app", "webui.paths", "webui.bridge",
        "webui.browser_server", "core.endpoint_check", "core.cli_app", "core.cli_ui",
        *(["webview.platforms.winforms", "webview.platforms.edgechromium", "pythonnet", "clr_loader"]
          if windows else ["webview.platforms.gtk", "gi"]),
    ]
    data_args = [
        "--add-data", f"{WEB_ASSETS}{sep}webui/assets",
        "--add-data", f"{ICON}{sep}assets",
        "--add-data", f"{ROOT / 'LICENSE_AND_PRIVACY.txt'}{sep}.",
        "--add-data", f"{ROOT / 'THIRD_PARTY_NOTICES.txt'}{sep}.",
        "--add-data", f"{ROOT / 'licenses'}{sep}licenses",
    ]
    ep_tools = ROOT / "tools" / "endpoint_check"
    if ep_tools.is_dir():
        data_args += ["--add-data", f"{ep_tools}{sep}tools/endpoint_check"]
    if PNG_ICON.is_file():
        data_args += ["--add-data", f"{PNG_ICON}{sep}assets"]

    return [
        str(ROOT / "app.py"),
        "--name", "netgit" if windows else LINUX_NAME,
        "--onedir" if onedir else "--onefile",
        *platform_args,
        "--noconfirm",
        "--clean",
        *[arg for name in EXCLUDES for arg in ("--exclude-module", name)],
        *[arg for module in hidden_imports for arg in ("--hidden-import", module)],
        # reportlab loads its built-in font metrics by name
        "--collect-submodules", "reportlab.pdfbase",
        *data_args,
        "--distpath", str(ROOT / "dist"),
        "--workpath", str(WORK),
        "--specpath", str(WORK),
        "--paths", str(ROOT),
    ]


def find_iscc() -> str | None:
    found = shutil.which("ISCC")
    if found:
        return found
    bases = [os.environ.get(v) for v in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
    for base in filter(None, bases):
        for folder in ("Inno Setup 6", "Inno Setup 7", r"Programs\Inno Setup 6", r"Programs\Inno Setup 7"):
            candidate = Path(base) / folder / "ISCC.exe"
            if candidate.exists():
                return str(candidate)
    return None


def build_linux() -> None:
    import platform
    if platform.machine().lower() not in ("x86_64", "amd64"):
        raise SystemExit("The Linux build targets x86-64; run it on an x86-64 machine.")
    try:
        import PyInstaller.__main__
        import webview          # noqa: F401
        import gi               # noqa: F401
        import reportlab        # noqa: F401
    except ImportError as exc:
        raise SystemExit(f"Missing dependency ({exc}). Run: pip install -r requirements.txt")
    make_icon()
    WORK.mkdir(exist_ok=True)
    parser = PyInstaller.__main__.generate_parser()
    parsed = parser.parse_args(pyinstaller_args("linux"))
    spec_path = Path(PyInstaller.__main__.run_makespec(**vars(parsed)))
    spec_path.write_text(patch_linux_spec(spec_path.read_text(encoding="utf-8")), encoding="utf-8")
    PyInstaller.__main__.run([
        str(spec_path),
        "--noconfirm",
        "--clean",
        "--distpath", str(ROOT / "dist"),
        "--workpath", str(WORK),
    ])
    if not LINUX_BIN.exists():
        raise SystemExit(f"Build failed: {LINUX_BIN.name} was not created.")
    LINUX_BIN.chmod(0o755)


def build_exe() -> None:
    try:
        import PyInstaller.__main__
        import webview          # noqa: F401  (fail early if missing)
        import reportlab        # noqa: F401
    except ImportError as exc:
        raise SystemExit(f"Missing dependency ({exc}). Run: pip install -r requirements.txt")
    make_icon()
    PyInstaller.__main__.run(pyinstaller_args())
    if not EXE.exists():
        raise SystemExit("Build failed: dist/netgit.exe was not created.")


def build_folder() -> None:
    """The installed app: a folder that Setup copies to Program Files."""
    make_icon()
    import PyInstaller.__main__
    PyInstaller.__main__.run(pyinstaller_args(onedir=True))
    if not (FOLDER / "netgit.exe").exists():
        raise SystemExit("Build failed: dist/netgit/netgit.exe was not created.")


def build_installer() -> None:
    build_folder()
    compiler = find_iscc()
    if not compiler:
        raise SystemExit("Inno Setup compiler (ISCC.exe) not found. Install it from "
                         "https://jrsoftware.org/isdl.php and run again.")
    subprocess.run([compiler, f"/DAppVersion={__version__}", str(ROOT / "installer.iss")], check=True, cwd=ROOT)
    if not SETUP.exists():
        raise SystemExit(f"Installer build failed: {SETUP.name} was not created.")


def checksum(path: Path) -> str:
    """One sha256sum-style line ('<hash>  <name>'), hashing the file in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while block := stream.read(1 << 20):
            digest.update(block)
    return f"{digest.hexdigest()}  {Path(path).name}"


def write_checksums(files, destination: Path) -> str:
    """Write SHA256SUMS.txt for the given files (sorted by name; each must exist; names must be unique)."""
    paths = sorted((Path(f) for f in files), key=lambda p: p.name)
    if not paths:
        raise SystemExit("No files to checksum.")
    names = [p.name for p in paths]
    if len(set(names)) != len(names):
        raise SystemExit("Two files share a name; the checksum list would be ambiguous.")
    missing = [p for p in paths if not p.is_file()]
    if missing:
        raise SystemExit(f"Missing release file: {missing[0]}")
    text = "\n".join(checksum(p) for p in paths) + "\n"
    Path(destination).write_text(text, encoding="ascii")
    return text


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build NetGit")
    parser.add_argument("--installer", action="store_true", help="also compile the Setup wizard (Windows)")
    parser.add_argument("--linux", action="store_true", help="build the Linux x86-64 executable")
    parser.add_argument("--icon-only", action="store_true", help="only generate the icons")
    parser.add_argument("--checksums", nargs="+", metavar="FILE", help="write SHA-256 checksums of these files")
    parser.add_argument("--out", default="SHA256SUMS.txt", help="where --checksums writes (default: %(default)s)")
    args = parser.parse_args(argv)
    if args.checksums:
        print(write_checksums(args.checksums, Path(args.out)), end="")
        return 0
    if args.icon_only:
        print(make_icon())
        return 0
    if args.linux or sys.platform.startswith("linux"):
        if not sys.platform.startswith("linux"):
            raise SystemExit("The Linux executable can only be built on Linux. Use the Release workflow on GitHub.")
        if args.installer:
            raise SystemExit("--installer is for Windows only.")
        build_linux()
        print(checksum(LINUX_BIN))
        return 0
    if sys.platform != "win32":
        raise SystemExit("netgit.exe can only be built on Windows. Use the Release workflow on GitHub.")
    build_exe()
    outputs = [EXE]
    if args.installer:
        build_installer()
        outputs.append(SETUP)
    print("\n".join(checksum(p) for p in outputs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
