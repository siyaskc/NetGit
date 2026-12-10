"""Background runner and HTML report parser for the integrated EndpointCheck suite."""
from __future__ import annotations

import html as html_mod
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable

from . import osinfo
from .runner import CREATE_NO_WINDOW, IS_WINDOWS, system_exe

_STEP_RE = re.compile(r"^\[(\d+)/(\d+)\]\s+(.+)$")
_LINUX_GUI_MSG_RE = re.compile(r"^#\s*\[(\d+)/(\d+)\]\s+(.+)$")
_RESULT_RE = re.compile(r"RESULT:\s*GOOD\s+(\d+)\s*\|\s*BAD\s+(\d+)\s*\|\s*NOT CHECKED\s+(\d+)", re.IGNORECASE)
_HTML_PATH_RE = re.compile(r"(?:HTML report saved here|Open this file in a browser[^:]*):\s*(.+\.html)", re.IGNORECASE)
_PDF_PATH_RE = re.compile(r"DONE\.\s*PDF saved here:\s*(.+\.pdf)", re.IGNORECASE)
_POC_REF_RE = re.compile(r"\s*\[PoC-(\d+)\]\s*$")


@dataclass(frozen=True)
class EndpointTools:
    root: Path
    ps1: Path | None
    ps1_legacy: Path | None
    bat: Path | None
    linux_py: Path | None
    linux_sh: Path | None
    readme: Path | None

    @property
    def available(self) -> bool:
        if IS_WINDOWS:
            return bool(self.ps1 and self.ps1.is_file())
        return bool(self.linux_py and self.linux_py.is_file())

    @property
    def expected_checks(self) -> int:
        return 65 if IS_WINDOWS else 66


def locate_tools(base_dir: Path | None = None) -> EndpointTools:
    """Locate bundled EndpointCheck scripts in dev or frozen PyInstaller bundles."""
    if base_dir is not None:
        base = Path(base_dir)
    else:
        meipass = getattr(sys, "_MEIPASS", None)
        base = Path(meipass) if meipass else Path(__file__).resolve().parent.parent
    folder = base / "tools" / "endpoint_check"

    def opt(rel: str) -> Path | None:
        p = folder / rel
        return p if p.is_file() else None

    return EndpointTools(
        root=folder,
        ps1=opt("EndpointCheck.ps1"),
        ps1_legacy=opt("EndpointCheck_Legacy.ps1"),
        bat=opt("Run_EndpointCheck.bat"),
        linux_py=opt("linux/EndpointCheck_Linux.py"),
        linux_sh=opt("linux/Run_EndpointCheck.sh"),
        readme=opt("README.txt"),
    )


def sanitize_label(label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9 _.-]+", "", str(label or "")).strip()
    return cleaned[:48]


def _default_report_root() -> Path:
    root = osinfo.config_dir() / "endpoint_reports"
    root.mkdir(parents=True, exist_ok=True)
    if not IS_WINDOWS:
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
    return root


class _TableAndPocParser(HTMLParser):
    """Minimal stdlib parser for EndpointCheck Windows/Linux generated HTML reports."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.findings: list[dict[str, Any]] = []
        self.not_checked_items: list[dict[str, str]] = []
        self.stats: dict[str, int] = {"total_issues": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
        self.info_map: dict[str, str] = {}
        self.pocs: dict[str, str] = {}

        self._table_mode = ""  # "fd" | "info" | "not_checked"
        self._in_tr = False
        self._tr_cls = ""
        self._in_td = False
        self._row_cells: list[str] = []
        self._cell_buf: list[str] = []

        self._in_poc = False
        self._poc_header = False
        self._poc_pre = False
        self._poc_hdr_buf: list[str] = []
        self._poc_pre_buf: list[str] = []

        self._in_stat = False
        self._stat_b = False
        self._stat_span = False
        self._stat_num = ""
        self._stat_lbl = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        cls = (attr_map.get("class") or "").strip()
        if tag == "div":
            tokens = cls.split()
            if "stat" in tokens:
                self._in_stat = True
                self._stat_num = ""
                self._stat_lbl = ""
            elif "poc" in tokens:
                self._in_poc = True
                self._poc_hdr_buf = []
                self._poc_pre_buf = []
            elif self._in_poc and "ph" in tokens:
                self._poc_header = True
        elif self._in_stat and tag == "b":
            self._stat_b = True
        elif self._in_stat and tag == "span":
            self._stat_span = True
        elif self._in_poc and tag == "pre":
            self._poc_pre = True
        elif tag == "table":
            tokens = cls.split()
            if "fd" in tokens:
                self._table_mode = "fd"
            elif "info" in tokens:
                self._table_mode = "info"
            elif "t" in tokens:
                self._table_mode = "generic"
            else:
                self._table_mode = ""
        elif self._table_mode and tag == "tr":
            self._in_tr = True
            self._tr_cls = cls
            self._row_cells = []
        elif self._in_tr and tag in ("td", "th"):
            self._in_td = True
            self._cell_buf = []

    def handle_endtag(self, tag: str) -> None:
        if self._in_stat and tag == "b":
            self._stat_b = False
        elif self._in_stat and tag == "span":
            self._stat_span = False
        elif self._in_stat and tag == "div":
            lbl = self._stat_lbl.strip().lower()
            try:
                val = int(self._stat_num.strip())
            except ValueError:
                val = 0
            if "total" in lbl:
                self.stats["total_issues"] = val
            elif lbl in ("critical", "high", "medium", "low"):
                self.stats[lbl] = val
            self._in_stat = False
        elif self._in_poc and tag == "div" and self._poc_header:
            self._poc_header = False
        elif self._in_poc and tag == "pre":
            self._poc_pre = False
        elif self._in_poc and tag == "div" and not self._poc_header:
            hdr = "".join(self._poc_hdr_buf).strip()
            m = re.match(r"PoC-(\d+)", hdr)
            if m:
                self.pocs[m.group(1)] = "".join(self._poc_pre_buf).strip()
            self._in_poc = False
        elif self._in_tr and tag in ("td", "th") and self._in_td:
            self._in_td = False
            self._row_cells.append("".join(self._cell_buf).strip())
        elif self._in_tr and tag == "tr":
            self._commit_row()
            self._in_tr = False
        elif tag == "table":
            self._table_mode = ""

    def _commit_row(self) -> None:
        cells = self._row_cells
        if not cells:
            return
        if self._table_mode == "info":
            for i in range(0, len(cells) - 1, 2):
                k = cells[i].strip().lower()
                if k:
                    self.info_map[k] = cells[i + 1].strip()
        elif self._table_mode == "fd" and len(cells) >= 5 and self._tr_cls.startswith("s"):
            raw_desc = cells[3]
            poc_m = _POC_REF_RE.search(raw_desc)
            poc_num = poc_m.group(1) if poc_m else ""
            desc = _POC_REF_RE.sub("", raw_desc).strip()
            self.findings.append({
                "id": cells[0],
                "title": cells[1],
                "severity": cells[2].upper(),
                "status": "BAD",
                "description": desc,
                "recommendation": cells[4],
                "poc_id": f"PoC-{poc_num}" if poc_num else "",
                "_poc_num": poc_num,
            })
        elif self._table_mode == "generic" and len(cells) == 2 and cells[0] not in ("Check", "Endpoint"):
            # "Checks not completed" table has columns Check | Reason
            if "skipped" in cells[1].lower() or "could not" in cells[1].lower() or "permission" in cells[1].lower() or "container" in cells[1].lower() or "not running" in cells[1].lower():
                self.not_checked_items.append({"title": cells[0], "reason": cells[1]})

    def handle_data(self, data: str) -> None:
        if self._stat_b:
            self._stat_num += data
        elif self._stat_span:
            self._stat_lbl += data
        elif self._poc_header:
            self._poc_hdr_buf.append(data)
        elif self._poc_pre:
            self._poc_pre_buf.append(data)
        elif self._in_td:
            self._cell_buf.append(data)


def parse_endpoint_html(html_text: str) -> dict[str, Any]:
    """Extract counts, endpoint metadata, findings, and PoC evidence from generated HTML."""
    parser = _TableAndPocParser()
    parser.feed(html_text or "")
    parser.close()

    for item in parser.findings:
        num = item.pop("_poc_num", "")
        item["poc_text"] = parser.pocs.get(num, "")

    title_m = re.search(r"<h1>Endpoint:\s*(.*?)</h1>", html_text or "", re.IGNORECASE | re.DOTALL)
    hostname = html_mod.unescape(re.sub(r"<[^>]+>", "", title_m.group(1))).strip() if title_m else ""

    return {
        "device": {
            "hostname": hostname or osinfo.SYSTEM,
            "ip_address": parser.info_map.get("ip address", "-"),
            "os": parser.info_map.get("operating system", osinfo.SYSTEM),
            "model": parser.info_map.get("model", ""),
            "issues_summary": parser.info_map.get("issues found", ""),
        },
        "severity_counts": dict(parser.stats),
        "findings": parser.findings,
        "not_checked_items": parser.not_checked_items,
    }


@dataclass
class EndpointOutcome:
    ok: bool
    cancelled: bool = False
    needs_admin: bool = False
    error: str = ""
    platform: str = osinfo.SYSTEM
    checks_total: int = 0
    checks_done: int = 0
    good: int = 0
    bad: int = 0
    not_checked: int = 0
    html_path: str = ""
    pdf_path: str = ""
    report_dir: str = ""
    severity_counts: dict[str, int] = field(default_factory=dict)
    device: dict[str, str] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    not_checked_items: list[dict[str, str]] = field(default_factory=list)
    log_lines: list[str] = field(default_factory=list)
    duration_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "cancelled": self.cancelled,
            "needs_admin": self.needs_admin,
            "error": self.error,
            "platform": self.platform,
            "checks_total": self.checks_total,
            "checks_done": self.checks_done,
            "good": self.good,
            "bad": self.bad,
            "not_checked": self.not_checked,
            "html_path": self.html_path,
            "pdf_path": self.pdf_path,
            "report_dir": self.report_dir,
            "severity_counts": dict(self.severity_counts),
            "device": dict(self.device),
            "findings": list(self.findings),
            "not_checked_items": list(self.not_checked_items),
            "log_lines": list(self.log_lines[-120:]),
            "duration_s": self.duration_s,
        }


class EndpointJob:
    """Runs the bundled Windows PowerShell or Linux Python EndpointCheck suite asynchronously."""

    def __init__(
        self,
        tools: EndpointTools | None = None,
        label: str = "",
        report_root: Path | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        popen=subprocess.Popen,
    ) -> None:
        self.tools = tools or locate_tools()
        self.label = sanitize_label(label)
        self.report_root = report_root or _default_report_root()
        self.on_progress = on_progress
        self._popen = popen
        self._proc: subprocess.Popen | None = None
        self._cancel = threading.Event()
        self.cancelled = False

    def cancel(self) -> None:
        self._cancel.set()
        self.cancelled = True
        proc = self._proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _stage_workspace(self) -> tuple[Path, list[str], dict[str, str], int]:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        run_dir = self.report_root / f"ep-{stamp}"
        run_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)

        if IS_WINDOWS:
            assert self.tools.ps1 is not None
            dst_main = run_dir / "EndpointCheck.ps1"
            shutil.copy2(self.tools.ps1, dst_main)
            if self.tools.ps1_legacy and self.tools.ps1_legacy.is_file():
                shutil.copy2(self.tools.ps1_legacy, run_dir / "EndpointCheck_Legacy.ps1")
            env["NETGIT_EP_LABEL"] = self.label
            wrapper = run_dir / "_netgit_ep_runner.ps1"
            wrapper.write_text(
                r"""$ErrorActionPreference = 'Continue'
function global:Read-Host {
    param([string]$Prompt = '')
    if ($Prompt -match 'System name') { return $env:NETGIT_EP_LABEL }
    return ''
}
function global:Start-Process {
    param(
        [Parameter(Position=0)][string]$FilePath,
        [Parameter(ValueFromRemainingArguments=$true)]$Remaining
    )
    if ($FilePath -and $FilePath -match 'explorer(\.exe)?$') { return $null }
    Microsoft.PowerShell.Management\Start-Process @PSBoundParameters
}
$target = Join-Path $PSScriptRoot 'EndpointCheck.ps1'
if ($PSVersionTable.PSVersion.Major -lt 5 -and (Test-Path (Join-Path $PSScriptRoot 'EndpointCheck_Legacy.ps1'))) {
    $target = Join-Path $PSScriptRoot 'EndpointCheck_Legacy.ps1'
}
& $target
""",
                encoding="utf-8",
            )
            ps = system_exe("powershell.exe")
            cmd = [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(wrapper)]
            return run_dir, cmd, env, 65

        assert self.tools.linux_py is not None
        linux_dir = run_dir / "linux"
        linux_dir.mkdir(parents=True, exist_ok=True)
        dst_py = linux_dir / "EndpointCheck_Linux.py"
        shutil.copy2(self.tools.linux_py, dst_py)
        cmd = [sys.executable, "-u", str(dst_py), "--gui"]
        if self.label:
            cmd.append(f"--label={self.label}")
        return run_dir, cmd, env, 66

    def run(self) -> EndpointOutcome:
        started = time.monotonic()
        if not self.tools.available:
            return EndpointOutcome(
                ok=False,
                error="EndpointCheck scripts were not found in tools/endpoint_check.",
            )

        if IS_WINDOWS:
            if osinfo.is_admin() is False:
                return EndpointOutcome(
                    ok=False,
                    needs_admin=True,
                    checks_total=65,
                    error="Administrator permission is required for Windows Endpoint Security checks. Restart NetGit as Administrator.",
                )
        else:
            if osinfo.is_admin() is False:
                return EndpointOutcome(
                    ok=False,
                    needs_admin=True,
                    checks_total=66,
                    error="Root (sudo) permission is required for Linux Endpoint Security checks. Run NetGit with sudo.",
                )

        run_dir, cmd, env, total_est = self._stage_workspace()
        log_lines: list[str] = []
        done_checks = 0
        current_label = "Initializing Endpoint Security checks..."
        good = bad = not_checked = 0
        html_path = ""
        pdf_path = ""

        popen_kwargs: dict[str, Any] = {
            "cwd": str(run_dir),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if IS_WINDOWS:
            popen_kwargs["creationflags"] = CREATE_NO_WINDOW

        try:
            proc = self._popen(cmd, **popen_kwargs)
            self._proc = proc
        except Exception as exc:
            return EndpointOutcome(ok=False, report_dir=str(run_dir), error=f"Could not start EndpointCheck: {exc}")

        last_pct = 1
        try:
            assert proc.stdout is not None
            for raw in proc.stdout:
                if self._cancel.is_set():
                    break
                line = raw.rstrip()
                if not line:
                    continue
                if line.isdigit():
                    last_pct = max(last_pct, min(99, int(line)))
                    continue
                log_lines.append(line)

                m_win = _STEP_RE.match(line)
                m_lin = _LINUX_GUI_MSG_RE.match(line) if not m_win else None
                step_m = m_win or m_lin
                if step_m:
                    done_checks = int(step_m.group(1))
                    total_est = max(total_est, int(step_m.group(2)))
                    current_label = step_m.group(3).strip()
                    last_pct = min(98, max(2, round((done_checks / max(total_est, 1)) * 96)))
                elif line.startswith("# "):
                    current_label = line[2:].strip()

                res_m = _RESULT_RE.search(line)
                if res_m:
                    good, bad, not_checked = int(res_m.group(1)), int(res_m.group(2)), int(res_m.group(3))

                h_m = _HTML_PATH_RE.search(line)
                if h_m:
                    html_path = h_m.group(1).strip()
                p_m = _PDF_PATH_RE.search(line)
                if p_m:
                    pdf_path = p_m.group(1).strip()

                if self.on_progress:
                    self.on_progress({
                        "done": done_checks,
                        "total": total_est,
                        "percent": last_pct,
                        "current": current_label,
                        "line": line,
                        "elapsed_s": round(time.monotonic() - started, 1),
                    })
            rc = proc.wait()
        finally:
            self._proc = None

        duration = round(time.monotonic() - started, 1)
        if self._cancel.is_set():
            return EndpointOutcome(
                ok=False,
                cancelled=True,
                checks_total=total_est,
                checks_done=done_checks,
                report_dir=str(run_dir),
                log_lines=log_lines,
                duration_s=duration,
            )

        if not html_path:
            htmls = sorted(run_dir.glob("EndpointReport_*.html"))
            if htmls:
                html_path = str(htmls[0])
        if not pdf_path:
            pdfs = sorted(run_dir.glob("EndpointReport_*.pdf"))
            if pdfs:
                pdf_path = str(pdfs[0])

        parsed: dict[str, Any] = {}
        if html_path and Path(html_path).is_file():
            try:
                parsed = parse_endpoint_html(Path(html_path).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                parsed = {}

        if rc != 0 and not html_path:
            err_tail = log_lines[-1] if log_lines else f"EndpointCheck exited with code {rc}."
            return EndpointOutcome(
                ok=False,
                needs_admin=(rc == 3),
                error=err_tail,
                checks_total=total_est,
                checks_done=done_checks,
                report_dir=str(run_dir),
                log_lines=log_lines,
                duration_s=duration,
            )

        return EndpointOutcome(
            ok=True,
            checks_total=total_est,
            checks_done=done_checks or total_est,
            good=good,
            bad=bad,
            not_checked=not_checked,
            html_path=html_path,
            pdf_path=pdf_path,
            report_dir=str(run_dir),
            severity_counts=parsed.get("severity_counts", {}),
            device=parsed.get("device", {}),
            findings=parsed.get("findings", []),
            not_checked_items=parsed.get("not_checked_items", []),
            log_lines=log_lines,
            duration_s=duration,
        )
