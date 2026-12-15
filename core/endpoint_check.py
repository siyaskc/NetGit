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
import xml.etree.ElementTree as ET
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
    posture_only: bool = False
    error: str = ""
    platform: str = osinfo.SYSTEM
    checks_total: int = 0
    checks_done: int = 0
    good: int = 0
    bad: int = 0
    not_checked: int = 0
    html_path: str = ""
    pdf_path: str = ""
    xml_path: str = ""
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
            "posture_only": self.posture_only,
            "error": self.error,
            "platform": self.platform,
            "checks_total": self.checks_total,
            "checks_done": self.checks_done,
            "good": self.good,
            "bad": self.bad,
            "not_checked": self.not_checked,
            "html_path": self.html_path,
            "pdf_path": self.pdf_path,
            "xml_path": self.xml_path,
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

        xml_path = ""
        outcome_kwargs = {
            "ok": True,
            "platform": osinfo.SYSTEM,
            "checks_total": total_est,
            "checks_done": done_checks or total_est,
            "good": good,
            "bad": bad,
            "not_checked": not_checked,
            "html_path": html_path,
            "pdf_path": pdf_path,
            "report_dir": str(run_dir),
            "severity_counts": parsed.get("severity_counts", {}),
            "device": parsed.get("device", {}),
            "findings": parsed.get("findings", []),
            "not_checked_items": parsed.get("not_checked_items", []),
            "log_lines": log_lines,
            "duration_s": duration,
        }
        try:
            target_xml = Path(html_path).with_suffix(".xml") if html_path else (run_dir / "EndpointReport.xml")
            xml_path = str(write_endpoint_xml(outcome_kwargs, target_xml))
        except OSError:
            xml_path = ""

        return EndpointOutcome(
            xml_path=xml_path,
            **{k: v for k, v in outcome_kwargs.items() if k != "platform"},
        )


_XML_DTD_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def _xml_text(elem: ET.Element, tag: str, value: Any) -> ET.Element:
    child = ET.SubElement(elem, tag)
    child.text = "" if value is None else str(value)
    return child


def render_endpoint_xml(outcome_data: dict[str, Any]) -> str:
    """Serialize an Endpoint Security outcome dictionary into indented, standalone XML."""
    data = outcome_data if isinstance(outcome_data, dict) else {}
    sc = data.get("severity_counts") or {}
    findings = list(data.get("findings") or [])
    not_checked = list(data.get("not_checked_items") or [])
    device = data.get("device") or {}

    root = ET.Element("netgitEndpointReport", {
        "schema": "netgit.endpoint/1",
        "generated": datetime.now().isoformat(timespec="seconds"),
    })
    _xml_text(root, "platform", data.get("platform") or osinfo.SYSTEM)
    _xml_text(root, "durationSeconds", data.get("duration_s", 0.0))

    crit = sc.get("critical", sum(1 for f in findings if str(f.get("severity", "")).upper() == "CRITICAL"))
    high = sc.get("high", sum(1 for f in findings if str(f.get("severity", "")).upper() == "HIGH"))
    med = sc.get("medium", sum(1 for f in findings if str(f.get("severity", "")).upper() == "MEDIUM"))
    low = sc.get("low", sum(1 for f in findings if str(f.get("severity", "")).upper() == "LOW"))
    ET.SubElement(root, "summary", {
        "good": str(int(data.get("good") or 0)),
        "bad": str(int(data.get("bad") or len(findings))),
        "notChecked": str(int(data.get("not_checked") or len(not_checked))),
        "checksDone": str(int(data.get("checks_done") or 0)),
        "checksTotal": str(int(data.get("checks_total") or 0)),
        "critical": str(int(crit)),
        "high": str(int(high)),
        "medium": str(int(med)),
        "low": str(int(low)),
    })

    dev_el = ET.SubElement(root, "device")
    _xml_text(dev_el, "hostname", device.get("hostname") or "")
    _xml_text(dev_el, "ipAddress", device.get("ip_address") or "")
    _xml_text(dev_el, "os", device.get("os") or "")
    if device.get("model"):
        _xml_text(dev_el, "model", device.get("model"))
    if device.get("issues_summary"):
        _xml_text(dev_el, "issuesSummary", device.get("issues_summary"))

    findings_el = ET.SubElement(root, "findings", {"count": str(len(findings))})
    for idx, f in enumerate(findings, 1):
        f_el = ET.SubElement(findings_el, "finding", {
            "id": str(f.get("id") or f"F-{idx}"),
            "severity": str(f.get("severity") or "INFO"),
            "pocId": str(f.get("poc_id") or ""),
        })
        _xml_text(f_el, "title", f.get("title") or "")
        _xml_text(f_el, "description", f.get("description") or "")
        _xml_text(f_el, "recommendation", f.get("recommendation") or "")
        if f.get("poc_text"):
            _xml_text(f_el, "poc", f.get("poc_text"))

    nc_el = ET.SubElement(root, "notCheckedItems", {"count": str(len(not_checked))})
    for idx, item in enumerate(not_checked, 1):
        it_el = ET.SubElement(nc_el, "item", {"id": str(item.get("id") or f"NC-{idx}")})
        _xml_text(it_el, "title", item.get("title") or "")
        _xml_text(it_el, "reason", item.get("reason") or "")

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def write_endpoint_xml(outcome_data: dict[str, Any], dest_path: Path | None = None) -> Path:
    """Write the Endpoint Security XML report safely and return its Path."""
    data = outcome_data if isinstance(outcome_data, dict) else {}
    if dest_path is None:
        rdir = Path(str(data.get("report_dir") or _default_report_root()))
        hpath = str(data.get("html_path") or "").strip()
        stem = Path(hpath).stem if hpath else f"EndpointReport_{datetime.now():%Y%m%d_%H%M%S}"
        dest = rdir / f"{stem}.xml"
    else:
        dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    xml_body = render_endpoint_xml(data)
    mode = 0o666 if os.name == "nt" else 0o600
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(xml_body.encode("utf-8"))
    if mode == 0o600:
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
    return dest


def parse_xml_preview(xml_text: str) -> dict[str, Any]:
    """Parse an arbitrary XML document safely (rejecting DTD/ENTITY declarations) into a viewer summary."""
    raw = xml_text or ""
    if _XML_DTD_RE.search(raw):
        raise ValueError("Refusing XML document containing DTD or ENTITY declarations.")
    root = ET.fromstring(raw)

    node_count = sum(1 for _ in root.iter())
    summary: dict[str, Any] = {
        "root_tag": root.tag,
        "schema": root.attrib.get("schema", ""),
        "generated": root.attrib.get("generated", ""),
        "node_count": node_count,
        "findings": [],
        "not_checked_items": [],
        "device": {},
        "severity_counts": {},
        "counts": {},
    }

    if root.tag == "netgitEndpointReport":
        sum_el = root.find("summary")
        if sum_el is not None:
            a = sum_el.attrib
            summary["counts"] = {
                "good": int(a.get("good", 0) or 0),
                "bad": int(a.get("bad", 0) or 0),
                "not_checked": int(a.get("notChecked", 0) or 0),
                "checks_done": int(a.get("checksDone", 0) or 0),
                "checks_total": int(a.get("checksTotal", 0) or 0),
            }
            summary["severity_counts"] = {
                "critical": int(a.get("critical", 0) or 0),
                "high": int(a.get("high", 0) or 0),
                "medium": int(a.get("medium", 0) or 0),
                "low": int(a.get("low", 0) or 0),
            }
        dev_el = root.find("device")
        if dev_el is not None:
            summary["device"] = {
                "hostname": dev_el.findtext("hostname", ""),
                "ip_address": dev_el.findtext("ipAddress", ""),
                "os": dev_el.findtext("os", ""),
                "model": dev_el.findtext("model", ""),
                "issues_summary": dev_el.findtext("issuesSummary", ""),
            }
        for f_el in root.findall("./findings/finding"):
            summary["findings"].append({
                "id": f_el.attrib.get("id", ""),
                "severity": f_el.attrib.get("severity", "INFO"),
                "poc_id": f_el.attrib.get("pocId", ""),
                "title": f_el.findtext("title", ""),
                "description": f_el.findtext("description", ""),
                "recommendation": f_el.findtext("recommendation", ""),
                "poc_text": f_el.findtext("poc", ""),
            })
        for nc_el in root.findall("./notCheckedItems/item"):
            summary["not_checked_items"].append({
                "id": nc_el.attrib.get("id", ""),
                "title": nc_el.findtext("title", ""),
                "reason": nc_el.findtext("reason", ""),
            })
    elif root.tag == "netgitReport":
        sys_el = root.find("system")
        if sys_el is not None:
            summary["device"] = {c.tag: (c.text or "") for c in sys_el}
        for chk_el in root.findall("./results/check"):
            st = chk_el.attrib.get("status", "INFO")
            summary["findings"].append({
                "id": chk_el.attrib.get("id", ""),
                "severity": "HIGH" if st == "FAIL" else ("MEDIUM" if st == "WARN" else "LOW"),
                "title": f"[{chk_el.attrib.get('layer', '')}] {chk_el.findtext('title', '')}".strip(),
                "description": chk_el.findtext("summary", ""),
                "recommendation": chk_el.findtext("recommendation", ""),
                "poc_text": "\n".join(d.text or "" for d in chk_el.findall("./details/detail")),
            })
    else:
        for idx, child in enumerate(list(root)[:40], 1):
            child_text = (child.text or "").strip() or ", ".join(f"{k}={v}" for k, v in child.attrib.items())
            summary["findings"].append({
                "id": child.attrib.get("id", f"XML-{idx}"),
                "severity": child.attrib.get("severity", "INFO").upper(),
                "title": f"<{child.tag}>",
                "description": child_text[:300],
                "recommendation": "",
                "poc_text": "",
            })

    return summary


@dataclass
class PostureFinding:
    fid: str
    title: str
    severity: str
    status: str
    description: str
    evidence: str = ""


def sanitize_readonly_text(text: str) -> str:
    """Strip any stray remediation/command phrasing so posture output stays strictly read-only."""
    clean = str(text or "")
    clean = re.sub(
        r"\b(?:run|execute|use|try)\s+(?:sudo\s+)?(?:ipconfig|nmcli|dhclient|systemctl|apt|winget|reboot|w32tm|"
        r"resolvectl|chronyc|timedatectl|netsh|Test-NetConnection|Set-\w+|Start-Service|Enable-NetAdapter)[^.!?\n]*[.!?]?",
        "",
        clean,
        flags=re.IGNORECASE,
    )
    return " ".join(clean.split()).strip()


def collect_local_posture(runner, snap=None) -> tuple[dict[str, str], list[PostureFinding], list[dict[str, str]]]:
    """Run strictly read-only unprivileged local endpoint posture checks (shared across CLI and UI)."""
    from .checks import ALL_CHECKS, Context
    from .models import ScanOptions, Status
    from .scanner import run_check
    from .snapshot import Snapshot

    if snap is None:
        snap = Snapshot.collect(runner)

    wanted = {"firewall", "services", "uptime", "hosts", "proxy", "vpn", "ports"}
    ctx = Context(runner, snap, ScanOptions())
    checks = {spec.check_id: run_check(spec, ctx) for spec in ALL_CHECKS if spec.check_id in wanted}
    findings: list[PostureFinding] = []
    not_checked: list[dict[str, str]] = []

    def add_from_check(fid: str, title: str, res, *, crit_on_fail: bool = False):
        if res is None or res.status is Status.SKIP:
            not_checked.append({"id": fid, "title": title, "reason": res.summary if res else "Not evaluated"})
            return
        if res.status is Status.FAIL:
            sev = "CRITICAL" if crit_on_fail else "HIGH"
            st = "BAD"
        elif res.status is Status.WARN:
            sev = "MEDIUM"
            st = "BAD"
        elif res.status is Status.INFO:
            sev = "LOW"
            st = "INFO"
        else:
            sev = "PASS"
            st = "GOOD"
        ev = " | ".join(res.details[:4]) if res.details else res.summary
        findings.append(PostureFinding(fid, title, sev, st, sanitize_readonly_text(res.summary), ev))

    add_from_check("EP-FW", "Host Firewall Posture", checks.get("firewall"))
    add_from_check("EP-SVC", "Critical Network Services", checks.get("services"))
    add_from_check("EP-BOOT", "System Uptime & Pending Reboot", checks.get("uptime"))
    add_from_check("EP-HOSTS", "Hosts File Integrity", checks.get("hosts"), crit_on_fail=True)
    add_from_check("EP-PROXY", "Proxy Configuration", checks.get("proxy"))
    add_from_check("EP-VPN", "VPN / Tunnel Interfaces", checks.get("vpn"))
    add_from_check("EP-PORTS", "Outbound Port Policy", checks.get("ports"))

    if getattr(runner, "platform", osinfo.SYSTEM) == "Linux":
        def read_opt(path: str) -> str | None:
            try:
                return runner.read_text(path).strip()
            except OSError:
                return None

        aslr = read_opt("/proc/sys/kernel/randomize_va_space")
        if aslr is not None:
            if aslr == "2":
                findings.append(PostureFinding("EP-LX-01", "Kernel ASLR", "PASS", "GOOD", "Full ASLR enabled (randomize_va_space=2).", f"randomize_va_space={aslr}"))
            elif aslr == "1":
                findings.append(PostureFinding("EP-LX-01", "Kernel ASLR", "MEDIUM", "BAD", "Partial ASLR enabled (randomize_va_space=1).", f"randomize_va_space={aslr}"))
            else:
                findings.append(PostureFinding("EP-LX-01", "Kernel ASLR", "HIGH", "BAD", "ASLR is disabled (randomize_va_space=0).", f"randomize_va_space={aslr}"))

        ptrace = read_opt("/proc/sys/kernel/yama/ptrace_scope")
        if ptrace is not None:
            if ptrace in ("1", "2", "3"):
                findings.append(PostureFinding("EP-LX-02", "Yama Ptrace Scope", "PASS", "GOOD", f"Ptrace restricted (ptrace_scope={ptrace}).", f"ptrace_scope={ptrace}"))
            else:
                findings.append(PostureFinding("EP-LX-02", "Yama Ptrace Scope", "MEDIUM", "BAD", "Unrestricted ptrace scope (ptrace_scope=0).", f"ptrace_scope={ptrace}"))

        passwd = read_opt("/etc/passwd")
        if passwd is not None:
            uid0 = []
            for line in passwd.splitlines():
                cols = line.split(":")
                if len(cols) >= 3 and cols[2] == "0":
                    uid0.append(cols[0])
            extra_uid0 = [u for u in uid0 if u != "root"]
            if extra_uid0:
                findings.append(PostureFinding("EP-LX-03", "Privileged UID 0 Accounts", "CRITICAL", "BAD",
                                               f"Non-root account(s) share UID 0: {', '.join(extra_uid0)}.",
                                               f"UID 0 entries: {', '.join(uid0)}"))
            elif uid0:
                findings.append(PostureFinding("EP-LX-03", "Privileged UID 0 Accounts", "PASS", "GOOD",
                                               "Only root holds UID 0 in /etc/passwd.", "UID 0 entries: root"))

        ip_fwd = read_opt("/proc/sys/net/ipv4/ip_forward")
        if ip_fwd is not None:
            if ip_fwd == "0":
                findings.append(PostureFinding("EP-LX-04", "IPv4 Packet Forwarding", "PASS", "GOOD", "IPv4 forwarding disabled (ip_forward=0).", "ip_forward=0"))
            else:
                findings.append(PostureFinding("EP-LX-04", "IPv4 Packet Forwarding", "MEDIUM", "BAD", "IPv4 packet forwarding is enabled (ip_forward=1).", "ip_forward=1"))

    device = {
        "hostname": snap.computer.get("hostname") or osinfo.SYSTEM,
        "ip_address": snap.local_ip or "-",
        "os": snap.computer.get("os") or getattr(runner, "platform", osinfo.SYSTEM),
        "model": str(snap.computer.get("build") or "-"),
    }
    return device, findings, not_checked


def run_unprivileged_posture_outcome(runner, snap=None, report_root: Path | None = None) -> EndpointOutcome:
    """Produce a full EndpointOutcome (with HTML and XML reports) from unprivileged read-only posture checks."""
    started = time.monotonic()
    device, posture_items, not_checked_items = collect_local_posture(runner, snap=snap)
    is_admin = osinfo.is_admin()
    if is_admin is False:
        if getattr(runner, "platform", osinfo.SYSTEM) == "Windows":
            not_checked_items.append({
                "id": "EP-ADMIN",
                "title": "Full 65-Check EndpointCheck.ps1 Suite (BitLocker, LSA Protection, Audit Policies, Registry Hardening)",
                "reason": "Requires Administrator privileges — click Restart as Administrator to run all 65 checks.",
            })
        else:
            not_checked_items.append({
                "id": "EP-ROOT",
                "title": "Full 66-Check EndpointCheck_Linux Suite",
                "reason": "Requires root (sudo) privileges for privileged system files.",
            })

    sev_counts = {"total_issues": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    good = bad = 0
    serialized: list[dict[str, Any]] = []
    for item in posture_items:
        if item.status == "BAD":
            bad += 1
            sev_counts["total_issues"] += 1
            k = item.severity.lower()
            if k in sev_counts:
                sev_counts[k] += 1
        elif item.status == "GOOD":
            good += 1
        serialized.append({
            "id": item.fid,
            "title": item.title,
            "severity": item.severity,
            "status": item.status,
            "description": item.description,
            "recommendation": "Review flagged posture finding; run full Endpoint Security audit with Administrator rights for deep registry/policy checks." if item.status == "BAD" else "",
            "poc_id": item.fid if item.status == "BAD" else "",
            "poc_text": item.evidence,
        })

    run_dir = (report_root or _default_report_root()) / f"posture-{datetime.now():%Y%m%d-%H%M%S}"
    html_path = ""
    xml_path = ""
    try:
        run_dir.mkdir(parents=True, exist_ok=True)
        rows = "\n".join(
            f"<tr><td>{html_mod.escape(f['id'])}</td><td>{html_mod.escape(f['severity'])}</td>"
            f"<td>{html_mod.escape(f['title'])}</td><td>{html_mod.escape(f['description'])}</td></tr>"
            for f in serialized
        )
        html_body = (
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            "<title>NetGit Unprivileged Endpoint Posture</title></head><body>"
            f"<h1>Endpoint: {html_mod.escape(str(device.get('hostname') or ''))}</h1>"
            f"<p>IP Address: {html_mod.escape(str(device.get('ip_address') or '-'))} | "
            f"OS: {html_mod.escape(str(device.get('os') or ''))}</p>"
            f"<table border='1' cellpadding='6'><thead><tr><th>ID</th><th>Severity</th><th>Check</th><th>Summary</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></body></html>\n"
        )
        h_file = run_dir / "EndpointReport_Posture.html"
        h_file.write_text(html_body, encoding="utf-8")
        html_path = str(h_file)
    except OSError:
        html_path = ""

    duration = round(time.monotonic() - started, 2)
    outcome_kwargs = {
        "ok": True,
        "needs_admin": bool(is_admin is False),
        "posture_only": True,
        "platform": osinfo.SYSTEM,
        "checks_total": len(serialized) + len(not_checked_items),
        "checks_done": len(serialized),
        "good": good,
        "bad": bad,
        "not_checked": len(not_checked_items),
        "html_path": html_path,
        "pdf_path": "",
        "report_dir": str(run_dir) if run_dir.is_dir() else "",
        "severity_counts": sev_counts,
        "device": device,
        "findings": serialized,
        "not_checked_items": not_checked_items,
        "log_lines": [
            "Running unprivileged read-only local endpoint posture checks (asInvoker)...",
            f"Completed {len(serialized)} posture checks: GOOD {good} | BAD {bad} | NOT CHECKED {len(not_checked_items)}",
        ],
        "duration_s": duration,
    }
    try:
        xml_path = str(write_endpoint_xml(outcome_kwargs, run_dir / "EndpointReport_Posture.xml"))
    except OSError:
        xml_path = ""

    return EndpointOutcome(
        xml_path=xml_path,
        **{k: v for k, v in outcome_kwargs.items() if k != "platform"},
    )
