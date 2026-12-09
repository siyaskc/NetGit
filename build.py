"""Build NetGit (PySide6 / Qt 6, LGPLv3) into executables.

    python build.py              Windows: generate the icon and build dist/netgit.exe (portable, one file)
    python build.py --installer  Windows: also build the one-folder app and compile Output/NetGit-Setup-v<version>.exe
                                 (needs Inno Setup). The installed app is a folder, so Qt starts fast and its shared
                                 libraries stay separate files, as the LGPL expects.
    python build.py --linux      Linux x86-64: build dist/netgit-linux-x86_64 (default on Linux)
    python build.py --icon-only  only generate assets/netgit.ico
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
from qtui.pages import PAGE_SPECS

ROOT = Path(__file__).resolve().parent
ICON = ROOT / "assets" / "netgit.ico"
WORK = ROOT / "build"
EXE = ROOT / "dist" / "netgit.exe"
FOLDER = ROOT / "dist" / "netgit"
LINUX_NAME = "netgit-linux-x86_64"
LINUX_BIN = ROOT / "dist" / LINUX_NAME
SETUP = ROOT / "Output" / f"NetGit-Setup-v{__version__}.exe"


def make_icon(path: Path = ICON) -> Path:
    """Write the 3-node NetGit mark as a multi-size Windows icon."""
    from core.logo import save_ico
    return save_ico(path)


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


# Packages NetGit never imports but that PyInstaller's hooks or an environment can still drag in, plus every Qt
# module the interface does not use (only QtCore, QtGui and QtWidgets are needed). Fewer files shorten a cold
# start and shrink the download. tests/test_startup.py checks that no excluded name is imported by the source.
EXCLUDES = (
    "numpy", "scipy", "pandas", "matplotlib", "IPython", "jupyter", "notebook", "pytest", "setuptools",
    "pkg_resources", "wheel", "pip", "distutils", "lib2to3", "pydoc_data", "test",
    "tkinter", "_tkinter", "customtkinter", "PyQt5", "PyQt6", "PySide2", "wx", "gi", "cv2", "sqlite3", "xmlrpc",
    "curses",
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick", "PySide6.QtQuick",
    "PySide6.QtQml", "PySide6.QtQuickWidgets", "PySide6.QtQuickControls2", "PySide6.Qt3DCore", "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets", "PySide6.QtPdf", "PySide6.QtPdfWidgets", "PySide6.QtSql", "PySide6.QtTest",
    "PySide6.QtDesigner", "PySide6.QtHelp", "PySide6.QtCharts", "PySide6.QtDataVisualization", "PySide6.QtSvg",
    "PySide6.QtSvgWidgets", "PySide6.QtPrintSupport", "PySide6.QtNetwork", "PySide6.QtOpenGL",
    "PySide6.QtOpenGLWidgets", "PySide6.QtConcurrent", "PySide6.QtDBus", "PySide6.QtXml", "PySide6.QtBluetooth",
    "PySide6.QtNfc", "PySide6.QtPositioning", "PySide6.QtSensors", "PySide6.QtSerialPort", "PySide6.QtWebSockets",
    "PySide6.QtScxml", "PySide6.QtStateMachine", "PySide6.QtRemoteObjects", "PySide6.QtSpatialAudio",
    "PySide6.QtTextToSpeech", "PySide6.QtUiTools", "PySide6.QtLocation", "PySide6.QtHttpServer",
)


def pyinstaller_args(target: str = "windows", onedir: bool = False) -> list[str]:
    sep = os.pathsep
    windows = target == "windows"
    platform_args = (["--noconsole", "--uac-admin", "--icon", str(ICON), "--version-file", str(version_file())]
                     if windows else [])      # Linux: no UAC, and the window icon is drawn at run time
    return [
        str(ROOT / "app.py"),
        "--name", "netgit" if windows else LINUX_NAME,
        "--onedir" if onedir else "--onefile",
        *platform_args,
        "--noconfirm",
        "--clean",
        *[arg for name in EXCLUDES for arg in ("--exclude-module", name)],
        # pages are imported by name when first opened, so PyInstaller cannot find them by itself
        *[arg for module, _ in PAGE_SPECS.values() for arg in ("--hidden-import", module)],
        "--hidden-import", "qtui.verify_dialog", "--hidden-import", "qtui.bot",
        # reportlab loads its built-in font metrics by name
        "--collect-submodules", "reportlab.pdfbase",
        "--add-data", f"{ICON}{sep}assets",
        "--add-data", f"{ROOT / 'LICENSE_AND_PRIVACY.txt'}{sep}.",
        "--add-data", f"{ROOT / 'THIRD_PARTY_NOTICES.txt'}{sep}.",
        "--add-data", f"{ROOT / 'licenses'}{sep}licenses",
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
        import PySide6        # noqa: F401
        import reportlab      # noqa: F401
    except ImportError as exc:
        raise SystemExit(f"Missing dependency ({exc}). Run: pip install -r requirements.txt")
    make_icon()
    PyInstaller.__main__.run(pyinstaller_args("linux"))
    if not LINUX_BIN.exists():
        raise SystemExit(f"Build failed: {LINUX_BIN.name} was not created.")
    LINUX_BIN.chmod(0o755)


def build_exe() -> None:
    try:
        import PyInstaller.__main__
        import PySide6        # noqa: F401  (fail early if missing)
        import reportlab      # noqa: F401
    except ImportError as exc:
        raise SystemExit(f"Missing dependency ({exc}). Run: pip install -r requirements.txt")
    make_icon()
    PyInstaller.__main__.run(pyinstaller_args())
    if not EXE.exists():
        raise SystemExit("Build failed: dist/netgit.exe was not created.")


def build_folder() -> None:
    """The installed app: a folder (netgit.exe plus Qt's shared libraries) that Setup copies to Program Files."""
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
    parser.add_argument("--icon-only", action="store_true", help="only generate the icon")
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
