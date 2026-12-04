"""Build NetGit into a single elevated Windows executable.

    python build.py              generate the icon and build dist/netgit.exe
    python build.py --installer  also compile Output/NetGit-Setup-v1.0.exe (needs Inno Setup)
    python build.py --icon-only  only generate assets/netgit.ico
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
WORK = ROOT / "build"
EXE = ROOT / "dist" / "netgit.exe"
SHORT_VERSION = ".".join(__version__.split(".")[:2])
SETUP = ROOT / "Output" / f"NetGit-Setup-v{SHORT_VERSION}.exe"
ICON_SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]


def make_icon(path: Path = ICON) -> Path:
    """Draw the NetGit mark: a blue tile with three connected network nodes."""
    from PIL import Image, ImageDraw

    scale = 4
    size = 256 * scale
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    def box(*values):
        return [v * scale for v in values]

    draw.rounded_rectangle(box(8, 8, 248, 248), radius=56 * scale, fill="#2563EB")
    nodes = [(76, 184), (76, 74), (184, 128)]
    for start, end in ((0, 1), (0, 2), (1, 2)):
        draw.line(box(*nodes[start], *nodes[end]), fill="#BFDBFE", width=15 * scale)
    for x, y in nodes:
        draw.ellipse(box(x - 29, y - 29, x + 29, y + 29), fill="#FFFFFF")
    draw.ellipse(box(172, 116, 196, 140), fill="#1D4ED8")
    path.parent.mkdir(parents=True, exist_ok=True)
    image.resize((256, 256), Image.LANCZOS).save(path, format="ICO", sizes=[(s, s) for s in ICON_SIZES])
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


def pyinstaller_args() -> list[str]:
    sep = os.pathsep
    return [
        str(ROOT / "app.py"),
        "--name", "netgit",
        "--onefile",
        "--noconsole",
        "--uac-admin",
        "--noconfirm",
        "--clean",
        "--icon", str(ICON),
        "--version-file", str(version_file()),
        # CustomTkinter loads themes and fonts from data files at run time
        "--collect-all", "customtkinter",
        "--add-data", f"{ICON}{sep}assets",
        "--add-data", f"{ROOT / 'LICENSE_AND_PRIVACY.txt'}{sep}.",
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


def build_exe() -> None:
    try:
        import PyInstaller.__main__
        import customtkinter  # noqa: F401  (fail early if missing)
    except ImportError as exc:
        raise SystemExit(f"Missing dependency ({exc}). Run: pip install -r requirements.txt")
    make_icon()
    PyInstaller.__main__.run(pyinstaller_args())
    if not EXE.exists():
        raise SystemExit("Build failed: dist/netgit.exe was not created.")


def build_installer() -> None:
    compiler = find_iscc()
    if not compiler:
        raise SystemExit("Inno Setup compiler (ISCC.exe) not found. Install it from "
                         "https://jrsoftware.org/isdl.php and run again.")
    subprocess.run([compiler, f"/DAppVersion={__version__}", f"/DShortVersion={SHORT_VERSION}",
                    str(ROOT / "installer.iss")], check=True, cwd=ROOT)
    if not SETUP.exists():
        raise SystemExit(f"Installer build failed: {SETUP.name} was not created.")


def checksum(path: Path) -> str:
    return f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build NetGit")
    parser.add_argument("--installer", action="store_true", help="also compile the Setup wizard")
    parser.add_argument("--icon-only", action="store_true", help="only generate the icon")
    args = parser.parse_args(argv)
    if args.icon_only:
        print(make_icon())
        return 0
    if sys.platform != "win32":
        raise SystemExit("netgit.exe can only be built on Windows. Use the Release workflow on GitHub.")
    build_exe()
    outputs = [EXE]
    if args.installer:
        build_installer()
        outputs.append(SETUP)
    sums = "\n".join(checksum(p) for p in outputs)
    (ROOT / "dist" / "SHA256SUMS.txt").write_text(sums + "\n", encoding="ascii")
    print(sums)
    return 0


if __name__ == "__main__":
    sys.exit(main())
