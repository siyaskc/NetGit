"""Linux-ready, strictly read-only NetGit CLI experience exposing all feasible capabilities."""
from __future__ import annotations

import argparse
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from . import __version__, osinfo
from .anonymize import Anonymizer, collect_secrets
from .cli_ui import (
    Column,
    Theme,
    priority_badge,
    render_banner,
    render_box,
    render_kv_panel,
    render_menu,
    render_section,
    render_table,
    should_use_color,
    strip_ansi,
    supports_unicode,
    terminal_width,
)
from .compare import compare_reports, load_report
from .connectors import ConnectorError, Http, collect_peers
from .endpoint_check import EndpointJob, EndpointOutcome, locate_tools, parse_endpoint_html
from .export import build_payload, default_filename, save_report, strip_remediation
from .models import CheckResult, Layer, ScanOptions, Status
from .netutil import is_valid_target
from .profiles import BY_KEY, GROUPS, IT_DEFAULT, MODULES, PRESETS, ordered
from .redact import ReportAnonymizer
from .runner import Runner
from .scanner import Scanner
from .snapshot import Snapshot
from .summary import domain_scores, metrics as summary_metrics
from .topology import TopologyData, classify_device, extract_topology
from .updater import check_for_update, published_checksums, verify_file
from .watch import WatchMonitor

LAYER_ALIASES: dict[str, Layer] = {
    "LINK": Layer.LINK,
    "L1": Layer.LINK,
    "L2": Layer.LINK,
    "IP": Layer.IP,
    "L3": Layer.IP,
    "OS": Layer.OS,
    "L4": Layer.OS,
    "APP": Layer.APP,
    "L7": Layer.APP,
    "SEC": Layer.SEC,
    "SECURITY": Layer.SEC,
}

PRESET_KEYS_LETTER = (
    ("A", "it", "IT Support (Default)"),
    ("B", "network", "Network Engineer"),
    ("C", "topology", "Topology & Path"),
    ("D", "security", "Security Audit"),
    ("E", "all", "Select All Modules"),
)

CRITICAL_CHECK_IDS = {
    "adapter", "apipa", "ip_config", "ip_conflict", "gateway", "internet",
    "dns", "hosts", "dns_integrity", "lan_port_23",
}
HIGH_WARN_CHECK_IDS = {
    "lan_shared_mac", "dns_transparent", "http_integrity", "proxy", "services",
}

_VERDICT_LABELS = {
    "critical": ("CRITICAL", "CRITICAL"),
    "degraded": ("DEGRADED", "HIGH"),
    "attention": ("ATTENTION", "MEDIUM"),
    "healthy": ("HEALTHY", "PASS"),
    "scoped": ("SCOPED (NO FAULTS IN SCOPE)", "INFO"),
    "inconclusive": ("INCONCLUSIVE", "SKIP"),
}

_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "SKIP": 5, "PASS": 6}


def _module_display_label(mod_label: str, platform_name: str) -> str:
    if platform_name == "Linux" and mod_label == "Windows Services & Time Sync":
        return "System Services & Time Sync"
    return mod_label


def _cli_metrics(report) -> dict[str, str]:
    base = summary_metrics(report)
    if report is None:
        return base
    if base.get("Latency") == "-":
        lat = report.get("latency")
        if lat and isinstance((lat.facts or {}).get("targets"), dict):
            avgs = [v["avg_ms"] for v in lat.facts["targets"].values() if isinstance(v, dict) and v.get("avg_ms") is not None]
            if avgs:
                base["Latency"] = f"{round(sum(avgs) / len(avgs), 1)} ms"
        if base.get("Latency") == "-":
            gw = report.get("gateway")
            if gw and (gw.facts or {}).get("avg_ms") is not None:
                base["Latency"] = f"{gw.facts['avg_ms']} ms"
    if base.get("Open ports") == "-":
        lan = report.get("lan_inventory")
        if lan and (lan.facts or {}).get("open_ports") is not None:
            base["Open ports"] = str(lan.facts["open_ports"])
    return base


def _priority_for_result(item: dict[str, Any], diag_severities: dict[str, str]) -> str:
    status = str(item.get("status") or "").upper()
    cid = str(item.get("check_id") or "")
    diag_sev = diag_severities.get(cid, "")
    if status == "FAIL":
        if diag_sev == "CRITICAL" or cid in CRITICAL_CHECK_IDS or cid.startswith("tls_"):
            return "CRITICAL"
        return "HIGH"
    if status == "WARN":
        if diag_sev in ("CRITICAL", "HIGH") or cid in HIGH_WARN_CHECK_IDS:
            return "HIGH"
        return "MEDIUM"
    if status == "INFO":
        return "INFO"
    if status == "SKIP":
        return "SKIP"
    if status == "PASS":
        return "PASS"
    return "INFO"


def _diag_severity_map(analysis_dict: dict[str, Any] | None) -> dict[str, str]:
    if not analysis_dict:
        return {}
    mapping: dict[str, str] = {}
    items = []
    if analysis_dict.get("primary"):
        items.append(analysis_dict["primary"])
    items.extend(analysis_dict.get("secondary") or [])
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for diag in items:
        sev = str(diag.get("severity") or "").upper()
        for cid in diag.get("evidence") or []:
            prev = mapping.get(cid)
            if prev is None or rank.get(sev, 9) < rank.get(prev, 9):
                mapping[cid] = sev
    return mapping


def _sanitize_readonly_text(text: str) -> str:
    """Strip any stray remediation/command phrasing so CLI output stays strictly read-only."""
    clean = str(text or "")
    clean = re.sub(
        r"\b(?:run|execute|use|try)\s+(?:sudo\s+)?(?:ipconfig|nmcli|dhclient|systemctl|apt|winget|reboot|w32tm|"
        r"resolvectl|chronyc|timedatectl|netsh|Test-NetConnection|Set-\w+|Start-Service|Enable-NetAdapter)[^.!?\n]*[.!?]?",
        "",
        clean,
        flags=re.IGNORECASE,
    )
    return " ".join(clean.split()).strip()


def _parse_layers_arg(raw: str) -> list[Layer]:
    layers: list[Layer] = []
    for token in re.split(r"[\s,]+", str(raw or "").strip()):
        if not token:
            continue
        layer = LAYER_ALIASES.get(token.upper())
        if layer is None:
            valid = ", ".join(sorted(LAYER_ALIASES))
            raise ValueError(f"Unknown layer {token!r}. Valid layer names: {valid}")
        if layer not in layers:
            layers.append(layer)
    return layers


def _parse_modules_arg(raw: str) -> list[str]:
    keys: list[str] = []
    for token in re.split(r"[\s,]+", str(raw or "").strip()):
        if not token:
            continue
        key = token.lower()
        if key not in BY_KEY:
            valid = ", ".join(BY_KEY)
            raise ValueError(f"Unknown module {token!r}. Valid modules: {valid}")
        if key not in keys:
            keys.append(key)
    return keys


@dataclass
class _PostureFinding:
    fid: str
    title: str
    severity: str
    status: str
    description: str
    evidence: str = ""


class CliSession:
    """Stateful, read-only CLI session wired to NetGit's core and engine modules."""

    def __init__(
        self,
        *,
        runner: Runner | None = None,
        http: Http | None = None,
        engines=None,
        endpoint_job_cls=EndpointJob,
        stdin=None,
        stdout=None,
        stderr=None,
        anonymize: bool = True,
        color: bool | None = None,
        width: int | None = None,
        input_fn: Callable[[str], str] | None = None,
    ) -> None:
        self.runner = runner or Runner()
        self.http = http or Http()
        self.engines = engines
        self.endpoint_job_cls = endpoint_job_cls
        self.stdin = stdin if stdin is not None else sys.stdin
        self.stdout = stdout if stdout is not None else sys.stdout
        self.stderr = stderr if stderr is not None else sys.stderr
        self.anonymize = bool(anonymize)
        self._color_override = color
        self._width_override = width
        self._input_fn = input_fn

        self._snapshot: Snapshot | None = None
        self._report = None
        self._analysis = None
        self._last_watch: dict[str, Any] | None = None
        self._last_endpoint: EndpointOutcome | None = None

    # ------------------------------------------------------------------
    # Output / terminal primitives
    # ------------------------------------------------------------------
    @property
    def theme(self) -> Theme:
        return Theme(should_use_color(self.stdout, self._color_override))

    @property
    def unicode(self) -> bool:
        return supports_unicode(self.stdout)

    @property
    def width(self) -> int:
        if self._width_override is not None:
            return max(74, min(120, int(self._width_override)))
        return terminal_width(self.stdout)

    def out(self, text: str = "") -> None:
        print(text, file=self.stdout, flush=True)

    def err(self, text: str) -> None:
        print(text, file=self.stderr, flush=True)

    def prompt(self, text: str) -> str:
        if self._input_fn is not None:
            return self._input_fn(text)
        self.stdout.write(text)
        self.stdout.flush()
        line = self.stdin.readline()
        if line == "":
            raise EOFError
        return line.rstrip("\r\n")

    def _privilege_badge(self) -> str:
        plat = getattr(self.runner, "platform", osinfo.SYSTEM)
        words = osinfo.elevation_words(plat)
        if plat == osinfo.SYSTEM:
            adm = osinfo.is_admin()
            return words[0] if adm is True else words[1] if adm is False else "UNKNOWN"
        return words[1]

    def _ensure_header_info(self) -> dict[str, str]:
        if self._snapshot is not None:
            return self._snapshot.header_info()
        # Use instant seed on real Runner; collect directly on fake/injected runners.
        if type(self.runner) is not Runner:
            snap = Snapshot.collect(self.runner)
            if snap.available:
                self._snapshot = snap
                return snap.header_info()
        plat = getattr(self.runner, "platform", osinfo.SYSTEM)
        return Snapshot.fast_header_info(plat)

    def _collect_snapshot(self, refresh: bool = False) -> Snapshot:
        if refresh or self._snapshot is None:
            self._snapshot = Snapshot.collect(self.runner)
        return self._snapshot

    def render_startup_banner(self) -> str:
        info = self._ensure_header_info()
        plat = getattr(self.runner, "platform", osinfo.SYSTEM)
        host = "<HOST-1>" if self.anonymize and info.get("hostname") not in (None, "", "Unknown") else info.get("hostname", "-")
        ip = "<IP-REDACTED>" if self.anonymize and info.get("local_ip") not in (None, "", "-", "None") else info.get("local_ip", "-")
        return render_banner(
            version=__version__,
            platform_name=plat,
            privilege=self._privilege_badge(),
            anonymized=self.anonymize,
            hostname=host,
            os_label=info.get("os") or plat,
            adapter=info.get("adapter") or "None",
            local_ip=ip,
            width=min(78, self.width),
            unicode=self.unicode,
            theme=self.theme,
        )

    def print_banner(self) -> None:
        self.out(self.render_startup_banner())

    # ------------------------------------------------------------------
    # Scan & Diagnostics
    # ------------------------------------------------------------------
    def _build_scan_request(
        self,
        *,
        preset: str = "",
        modules: Sequence[str] | None = None,
        layers: Sequence[Layer] | None = None,
        smb_host: str = "",
        rdp_host: str = "",
        sweep_target: str = "",
        tls_target: str = "",
        sites: str = "",
    ):
        from engine.scan_plan import Targets, build_plan
        from core.checks import ALL_CHECKS

        opts = ScanOptions(smb_host=smb_host.strip(), rdp_host=rdp_host.strip())
        if opts.smb_host and not is_valid_target(opts.smb_host):
            raise ValueError(f"Invalid SMB host target: {opts.smb_host!r}")
        if opts.rdp_host and not is_valid_target(opts.rdp_host):
            raise ValueError(f"Invalid RDP host target: {opts.rdp_host!r}")

        if layers:
            wanted_layers = {layer.value for layer in layers}
            checks = [c for c in ALL_CHECKS if c.layer.value in wanted_layers]
            if not checks:
                raise ValueError("No diagnostic checks matched the selected layer(s).")
            profile = [f"Layer: {layer.value}" for layer in layers]
            return checks, [], opts, profile, False

        if preset:
            if preset not in PRESETS:
                raise ValueError(f"Unknown preset {preset!r}. Valid presets: {', '.join(PRESETS)}")
            selected = list(PRESETS[preset][1])
        elif modules:
            selected = [m.key for m in ordered(modules)]
        else:
            selected = list(IT_DEFAULT)

        targets = Targets(sweep=sweep_target.strip(), tls=tls_target.strip(), sites=sites.strip())
        plan = build_plan(selected, targets, opts, self.engines)
        needs_sweep_consent = "sweep" in set(plan.modules)
        return plan.checks, plan.stages, plan.options, plan.profile, needs_sweep_consent

    def run_scan(
        self,
        *,
        preset: str = "",
        modules: Sequence[str] | None = None,
        layers: Sequence[Layer] | None = None,
        smb_host: str = "",
        rdp_host: str = "",
        sweep_target: str = "",
        tls_target: str = "",
        sites: str = "",
        authorize_sweep: bool = False,
        show_progress: bool = True,
    ) -> tuple[Any, Any]:
        from engine import analyze

        checks, stages, opts, profile, needs_consent = self._build_scan_request(
            preset=preset, modules=modules, layers=layers,
            smb_host=smb_host, rdp_host=rdp_host,
            sweep_target=sweep_target, tls_target=tls_target, sites=sites,
        )
        if needs_consent and not authorize_sweep:
            raise PermissionError(
                "Port & LAN Sweep requires explicit authorization (--authorize-sweep or interactive confirmation)."
            )

        def progress(done, total, label, _result):
            if show_progress:
                self.err(f"[{done:2}/{total}] {label}")

        scanner = Scanner(self.runner)
        report = scanner.scan(opts, progress=progress if show_progress else None,
                              checks=checks, stages=stages, profile=profile)
        analysis = analyze(report.results, report.unselected)
        self._report = report
        self._analysis = analysis
        self._snapshot = report.snapshot
        return report, analysis

    def format_scan_report(self, report, analysis, *, anonymize: bool | None = None) -> str:
        anon = self.anonymize if anonymize is None else bool(anonymize)
        payload = build_payload(report, analysis, anonymize=anon, include_remediation=False)
        payload = strip_remediation(payload)

        w = self.width
        u = self.unicode
        t = self.theme
        sys_info = payload.get("system") or {}
        counts = payload.get("counts") or {}
        analysis_dict = payload.get("analysis") or {}
        diag_map = _diag_severity_map(analysis_dict)

        verdict_raw = str(analysis_dict.get("verdict") or "inconclusive").lower()
        verdict_label, verdict_lvl = _VERDICT_LABELS.get(verdict_raw, (verdict_raw.upper(), "INFO"))

        parts: list[str] = []
        overview_pairs = [
            ("Hostname", str(sys_info.get("hostname") or "Unknown")),
            ("OS / Platform", str(sys_info.get("os") or "Unknown")),
            ("Active Adapter", str(sys_info.get("adapter") or "None")),
            ("Local IP", str(sys_info.get("local_ip") or "None")),
            ("Generated", f"{payload.get('generated', '')} ({payload.get('duration_s', 0)} s)"),
            ("Privacy Mode", "Anonymized (default)" if payload.get("anonymized") else "Raw (--no-anonymize)"),
            ("Verdict", t.level(verdict_lvl, verdict_label)),
            ("Status Counts", "  ".join(f"{k}:{counts.get(k, 0)}" for k in ("FAIL", "WARN", "PASS", "INFO", "SKIP"))),
        ]
        plat_name = getattr(self.runner, "platform", osinfo.SYSTEM)
        if payload.get("profile"):
            labels = [_module_display_label(lbl, plat_name) for lbl in payload["profile"]]
            overview_pairs.append(("Modules", ", ".join(labels)))
        if payload.get("cancelled"):
            overview_pairs.append(("Notice", "Scan cancelled early — results are partial"))
        parts.append(render_kv_panel("SCAN OVERVIEW (READ-ONLY)", overview_pairs, width=w, unicode=u, theme=t))

        # Headline Metrics & Domain Health
        m_vals = _cli_metrics(report)
        d_scores = domain_scores(report)
        metric_rows = [
            ("Latency", m_vals.get("Latency", "-"), "IT Support", d_scores.get("IT Support", {}).get("label", "-")),
            ("DNS Health", m_vals.get("DNS health", "-"), "Networking", d_scores.get("Networking", {}).get("label", "-")),
            ("Open Ports", m_vals.get("Open ports", "-"), "Topology", d_scores.get("Topology", {}).get("label", "-")),
            ("TLS Status", m_vals.get("TLS status", "-"), "Security", d_scores.get("Security", {}).get("label", "-")),
        ]
        parts.append(render_section("HEADLINE METRICS & DOMAIN SCORES", width=w, unicode=u, theme=t))
        parts.append(render_table(
            (
                Column("Metric", min_width=12, max_width=18, wrap=False),
                Column("Value", min_width=10, max_width=18, wrap=False),
                Column("Domain", min_width=12, max_width=18, wrap=False),
                Column("Health", min_width=8, max_width=12, align="right", wrap=False),
            ),
            metric_rows,
            max_width=w,
            unicode=u,
            theme=t,
        ))

        # Classify results and highlight CRITICAL / HIGH / MEDIUM items in a spotlight table
        enriched: list[tuple[str, dict[str, Any]]] = []
        for item in payload.get("results") or []:
            pri = _priority_for_result(item, diag_map)
            enriched.append((pri, item))

        spotlight = [(pri, item) for pri, item in enriched if pri in ("CRITICAL", "HIGH", "MEDIUM")]
        spotlight.sort(key=lambda pair: (_SEV_RANK.get(pair[0], 9), pair[1].get("layer", ""), pair[1].get("title", "")))

        parts.append(render_section("HIGH-PRIORITY & CRITICAL FINDINGS SPOTLIGHT", width=w, unicode=u, theme=t))
        if spotlight:
            spot_rows = []
            spot_levels = []
            for pri, item in spotlight:
                spot_rows.append((
                    priority_badge(pri),
                    str(item.get("status") or ""),
                    str(item.get("layer") or ""),
                    str(item.get("title") or ""),
                    _sanitize_readonly_text(str(item.get("summary") or "")),
                ))
                spot_levels.append(pri)
            parts.append(render_table(
                (
                    Column("Priority", min_width=8, max_width=10, wrap=False),
                    Column("Status", min_width=6, max_width=8, wrap=False),
                    Column("Layer", min_width=14, max_width=24, wrap=True),
                    Column("Check", min_width=16, max_width=26, wrap=True),
                    Column("Observed Finding", min_width=20, max_width=48, wrap=True),
                ),
                spot_rows,
                row_levels=spot_levels,
                max_width=w,
                unicode=u,
                theme=t,
            ))
        else:
            parts.append(t.ok("  [OK] No critical, high, or medium severity findings detected."))

        # Observed Root-Cause Analysis (strictly read-only; no steps or commands)
        if analysis_dict:
            parts.append(render_section("OBSERVED ROOT-CAUSE SUMMARY (READ-ONLY)", width=w, unicode=u, theme=t))
            cause_rows = [("Overall Verdict", verdict_label), ("Analysis", str(analysis_dict.get("summary") or ""))]
            primary = analysis_dict.get("primary")
            if primary:
                ev = ", ".join(primary.get("evidence") or [])
                cause_rows.append(("Primary Cause", f"[{primary.get('severity')}] {primary.get('title')}: {primary.get('cause')} (evidence: {ev})"))
            for idx, sec in enumerate(analysis_dict.get("secondary") or [], 1):
                cause_rows.append((f"Secondary #{idx}", f"[{sec.get('severity')}] {sec.get('title')}: {sec.get('cause')}"))
            if analysis_dict.get("unverified"):
                cause_rows.append(("Unverified Checks", ", ".join(analysis_dict["unverified"])))
            parts.append(render_table(
                (
                    Column("Item", min_width=14, max_width=20, wrap=False),
                    Column("Observation", min_width=34, max_width=max(44, w - 28), wrap=True),
                ),
                cause_rows,
                row_levels=[verdict_lvl if r[0] == "Overall Verdict" else "" for r in cause_rows],
                max_width=w,
                unicode=u,
                theme=t,
            ))

        # Full Layer-by-Layer Results Table
        all_rows = []
        all_levels = []
        for pri, item in enriched:
            all_rows.append((
                priority_badge(pri),
                str(item.get("status") or ""),
                str(item.get("layer") or ""),
                str(item.get("title") or ""),
                _sanitize_readonly_text(str(item.get("summary") or "")),
            ))
            all_levels.append(pri)
        parts.append(render_section("FULL DIAGNOSTIC MATRIX (ALL CHECKS)", width=w, unicode=u, theme=t))
        parts.append(render_table(
            (
                Column("Priority", min_width=8, max_width=10, wrap=False),
                Column("Status", min_width=6, max_width=8, wrap=False),
                Column("Layer", min_width=14, max_width=24, wrap=True),
                Column("Check", min_width=16, max_width=26, wrap=True),
                Column("Summary", min_width=20, max_width=48, wrap=True),
            ),
            all_rows,
            row_levels=all_levels,
            max_width=w,
            unicode=u,
            theme=t,
        ))

        # Technical Observation Details for flagged/security items
        detailed = [
            (pri, item)
            for pri, item in enriched
            if item.get("details") and (pri in ("CRITICAL", "HIGH", "MEDIUM") or item.get("layer") == Layer.SEC.value)
        ]
        if detailed:
            det_rows = []
            det_levels = []
            for pri, item in detailed:
                snippet = " | ".join(str(d) for d in (item.get("details") or [])[:6])
                det_rows.append((priority_badge(pri), str(item.get("title") or ""), snippet))
                det_levels.append(pri)
            parts.append(render_section("OBSERVED EVIDENCE DETAILS", width=w, unicode=u, theme=t))
            parts.append(render_table(
                (
                    Column("Priority", min_width=8, max_width=10, wrap=False),
                    Column("Check", min_width=18, max_width=28, wrap=True),
                    Column("Telemetry & Evidence", min_width=30, max_width=max(44, w - 48), wrap=True),
                ),
                det_rows,
                row_levels=det_levels,
                max_width=w,
                unicode=u,
                theme=t,
            ))

        return "\n\n".join(parts)

    # ------------------------------------------------------------------
    # Topology & Host/Device Info
    # ------------------------------------------------------------------
    def _topology_diagram(self, data: TopologyData) -> str:
        dev_label = (data.device_info or {}).get("label") or "Host"
        gw_label = data.gateway or "No Gateway"
        gw_mac = f" [{data.gateway_mac}]" if data.gateway_mac else ""
        inet = "Reachable" if data.internet_ok is True else "Unreachable" if data.internet_ok is False else "Not tested"
        arrow = " ──▶ " if self.unicode else " --> "
        lines = [
            f"[{data.hostname or 'This PC'} | {dev_label}]",
            f"   {arrow}[{data.adapter or 'No Adapter'} | {data.local_ip or '-'} | {data.subnet or 'no subnet'}]",
            f"   {arrow}[Gateway: {gw_label}{gw_mac} | VLAN: {data.vlan or 'untagged'}]",
            f"   {arrow}[DNS: {', '.join(data.dns_servers) or 'none'} | Internet: {inet}]",
        ]
        if data.hops:
            hop_str = " -> ".join(f"#{h['hop']}:{h.get('ip') or '*'}" for h in data.hops[:5])
            lines.append(f"   {arrow}[Route Hops: {hop_str}]")
        return render_box(lines, width=min(84, self.width), unicode=self.unicode, theme=self.theme,
                          title="NETWORK PATH TOPOLOGY")

    def cmd_topology(self, *, anonymize: bool | None = None, refresh: bool = False,
                     save_path: str = "") -> int:
        anon = self.anonymize if anonymize is None else bool(anonymize)
        snap = self._collect_snapshot(refresh=refresh)
        if self._report is None or refresh:
            # Lightweight topology + route/arp probe if full scan has not been run yet
            self.run_scan(modules=["topology", "path", "vlan"], show_progress=False)
            snap = self._snapshot or snap
        data = extract_topology(self._report, snap, anonymize=anon)
        dev = dict(data.device_info or classify_device(hostname=data.hostname, os_name=snap.computer.get("os", ""),
                                                       adapter=data.adapter, vlan=data.vlan))
        adapter_obj = snap.active_adapter or {}
        w, u, t = self.width, self.unicode, self.theme

        pairs = [
            ("Hostname", data.hostname or "Unknown"),
            ("Device Classification", f"{dev.get('label', 'Endpoint')} ({dev.get('kind', 'endpoint')})"),
            ("Classification Basis", dev.get("reason", "-")),
            ("Active Adapter", f"{data.adapter or 'None'} ({adapter_obj.get('link_speed') or 'speed unknown'})"),
            ("Local IP / Subnet", f"{data.local_ip or '-'}  /  {data.subnet or '-'}"),
            ("VLAN Tag", str(data.vlan) if data.vlan else "Untagged"),
            ("Default Gateway", f"{data.gateway or 'None'}" + (f" ({data.gateway_mac})" if data.gateway_mac else "")),
            ("DNS Servers", ", ".join(data.dns_servers) or "None"),
            ("Internet Reachability", "Reachable" if data.internet_ok is True else "Unreachable" if data.internet_ok is False else "Not tested"),
            ("Privacy Mode", "Anonymized" if data.anonymized else "Raw"),
        ]
        blocks = [
            render_kv_panel("TOPOLOGY & HOST / DEVICE INFO", pairs, width=w, unicode=u, theme=t),
            self._topology_diagram(data),
        ]

        # ARP / Neighbor table
        neigh_rows = []
        neigh_levels = []
        mac_counts: dict[str, int] = {}
        for n in data.neighbors:
            if n.mac and n.mac != "MAC pending":
                mac_counts[n.mac] = mac_counts.get(n.mac, 0) + 1
        for n in data.neighbors:
            dup = n.mac in mac_counts and mac_counts[n.mac] > 1
            lvl = "HIGH" if dup else ("INFO" if "gateway" in n.role.lower() else "PASS")
            pri = priority_badge("HIGH" if dup else "INFO")
            neigh_rows.append((pri, n.ip, n.mac, n.state, n.role, n.device_kind))
            neigh_levels.append(lvl)
        blocks.append(render_section("ARP & NEIGHBOR TABLE", width=w, unicode=u, theme=t))
        blocks.append(render_table(
            (
                Column("Priority", min_width=8, max_width=10, wrap=False),
                Column("IP Address", min_width=14, max_width=22, wrap=False),
                Column("MAC Address", min_width=17, max_width=20, wrap=False),
                Column("State", min_width=8, max_width=14, wrap=False),
                Column("Role", min_width=12, max_width=20, wrap=True),
                Column("Class", min_width=8, max_width=14, wrap=False),
            ),
            neigh_rows,
            row_levels=neigh_levels,
            max_width=w,
            unicode=u,
            theme=t,
            empty_message="No ARP neighbors reported.",
        ))

        # Routes & Hops table
        path_rows = []
        for r in data.routes:
            path_rows.append(("Route", r.get("prefix", ""), r.get("next_hop", "on-link") or "on-link", f"metric {r.get('metric', 0)}"))
        for h in data.hops:
            ms = f"{h['avg_ms']} ms" if h.get("avg_ms") is not None else "no reply"
            path_rows.append((f"Hop {h['hop']}", "Route trace", h.get("ip") or "*", ms))
        blocks.append(render_section("ROUTES & 5-HOP PATH SUMMARY", width=w, unicode=u, theme=t))
        blocks.append(render_table(
            (
                Column("Type", min_width=8, max_width=10, wrap=False),
                Column("Destination / Probe", min_width=14, max_width=22, wrap=False),
                Column("Next Hop / Router", min_width=15, max_width=24, wrap=False),
                Column("Metric / RTT", min_width=12, max_width=18, wrap=False),
            ),
            path_rows,
            max_width=w,
            unicode=u,
            theme=t,
            empty_message="No routes or hops recorded.",
        ))

        rendered = "\n\n".join(blocks)
        self.out(rendered)
        if save_path:
            out_path = self._write_cli_text_or_json(save_path, rendered, {
                "schema": "netgit.topology/1",
                "anonymized": data.anonymized,
                "hostname": data.hostname,
                "device_info": dev,
                "adapter": data.adapter,
                "local_ip": data.local_ip,
                "subnet": data.subnet,
                "vlan": data.vlan,
                "gateway": data.gateway,
                "gateway_mac": data.gateway_mac,
                "dns_servers": data.dns_servers,
                "neighbors": [vars(n) for n in data.neighbors],
                "routes": data.routes,
                "hops": data.hops,
            }, anon=anon)
            self.err(f"Saved topology output: {out_path}")
        return 0

    # ------------------------------------------------------------------
    # Watch Telemetry (Latency, Jitter, Packet Loss & Throughput)
    # ------------------------------------------------------------------
    def _default_watch_targets(self) -> list[str]:
        snap = self._collect_snapshot()
        targets = []
        if snap.gateway and is_valid_target(snap.gateway):
            targets.append(snap.gateway)
        for t_ip in ("1.1.1.1", "8.8.8.8"):
            if t_ip not in targets:
                targets.append(t_ip)
        return targets

    def cmd_watch(
        self,
        *,
        targets: Sequence[str] | None = None,
        samples: int = 5,
        interval: float = 0.5,
        anonymize: bool | None = None,
        save_path: str = "",
        show_live: bool = True,
    ) -> int:
        anon = self.anonymize if anonymize is None else bool(anonymize)
        chosen_targets = [t.strip() for t in (targets or []) if t.strip()] or self._default_watch_targets()
        if len(chosen_targets) > 6:
            raise ValueError(f"Watch supports up to 6 targets at once ({len(chosen_targets)} given).")
        samples = max(1, min(300, int(samples)))
        interval = max(0.05, min(30.0, float(interval)))

        snap = self._collect_snapshot()
        gateway = snap.gateway or ""
        link_speed = str((snap.active_adapter or {}).get("link_speed") or "unknown")
        stop_evt = threading.Event()
        mon = WatchMonitor(chosen_targets, self.runner, interval=interval, track_throughput=True)

        for idx in range(samples):
            mon.poll_once(stop_evt)
            if show_live:
                lat_bits = []
                for t_name, st in mon.stats.items():
                    last = st.recent[-1] if st.recent else None
                    lat_bits.append(f"{t_name}={last}ms" if last is not None else f"{t_name}=LOST")
                speed_bit = f" | RX={mon.down_mbps:.2f} Mbps TX={mon.up_mbps:.2f} Mbps" if mon.down_mbps is not None else ""
                self.err(f"  [{idx + 1}/{samples}] " + "  ".join(lat_bits) + speed_bit)
            if idx + 1 < samples:
                time.sleep(interval)

        # Build summary tables
        rows = []
        levels = []
        for t_name, st in mon.stats.items():
            if st.loss_pct >= 20 or st.drops > 0 and st.sent == st.lost:
                pri, lvl = priority_badge("CRITICAL"), "CRITICAL"
            elif st.loss_pct > 0 or (st.avg_ms is not None and st.avg_ms > 100) or (st.jitter_ms is not None and st.jitter_ms > 25):
                pri, lvl = priority_badge("HIGH"), "HIGH"
            else:
                pri, lvl = priority_badge("PASS"), "PASS"

            disp_target = self._anonymize_text(t_name, snap) if anon else t_name
            rows.append((
                pri,
                disp_target,
                str(st.sent),
                f"{st.loss_pct:.1f}%",
                str(st.drops),
                f"{st.min_ms}" if st.min_ms is not None else "-",
                f"{st.avg_ms}" if st.avg_ms is not None else "-",
                f"{st.max_ms}" if st.max_ms is not None else "-",
                f"{st.jitter_ms}" if st.jitter_ms is not None else "0.0",
                "UNSTABLE / LOSS" if lvl in ("CRITICAL", "HIGH") else "STABLE",
            ))
            levels.append(lvl)

        w, u, t = self.width, self.unicode, self.theme
        verdict = mon.verdict(gateway)
        if anon:
            verdict = self._anonymize_text(verdict, snap)

        blocks = [
            render_section("WATCH TELEMETRY — LATENCY, JITTER & PACKET LOSS", width=w, unicode=u, theme=t),
            render_table(
                (
                    Column("Priority", min_width=8, max_width=10, wrap=False),
                    Column("Target", min_width=12, max_width=20, wrap=False),
                    Column("Sent", min_width=4, max_width=6, align="right", wrap=False),
                    Column("Loss%", min_width=6, max_width=7, align="right", wrap=False),
                    Column("Drops", min_width=5, max_width=6, align="right", wrap=False),
                    Column("Min", min_width=4, max_width=6, align="right", wrap=False),
                    Column("Avg", min_width=5, max_width=7, align="right", wrap=False),
                    Column("Max", min_width=4, max_width=6, align="right", wrap=False),
                    Column("Jit", min_width=4, max_width=6, align="right", wrap=False),
                    Column("State", min_width=10, max_width=16, wrap=False),
                ),
                rows,
                row_levels=levels,
                max_width=w,
                unicode=u,
                theme=t,
            ),
            render_kv_panel(
                "THROUGHPUT & WATCH VERDICT",
                [
                    ("Download Rate", f"{mon.down_mbps:.2f} Mbps" if mon.down_mbps is not None else "Unavailable (requires >=2 interface byte samples)"),
                    ("Upload Rate", f"{mon.up_mbps:.2f} Mbps" if mon.up_mbps is not None else "-"),
                    ("Peak Down Rate", f"{mon.peak_down_mbps:.2f} Mbps" if mon.down_mbps is not None else "-"),
                    ("Adapter Link Speed", link_speed),
                    ("Watch Verdict", verdict),
                    ("Outage Events", " | ".join(list(mon.events)[-5:]) or "None recorded"),
                ],
                width=w,
                unicode=u,
                theme=t,
            ),
        ]
        rendered = "\n\n".join(blocks)
        self.out(rendered)

        self._last_watch = {
            "verdict": verdict,
            "down_mbps": mon.down_mbps,
            "up_mbps": mon.up_mbps,
            "peak_down_mbps": mon.peak_down_mbps,
            "link_speed": link_speed,
            "targets": [
                {
                    "target": self._anonymize_text(name, snap) if anon else name,
                    "sent": st.sent, "lost": st.lost, "loss_pct": st.loss_pct, "drops": st.drops,
                    "min_ms": st.min_ms, "avg_ms": st.avg_ms, "max_ms": st.max_ms, "jitter_ms": st.jitter_ms,
                }
                for name, st in mon.stats.items()
            ],
        }
        if save_path:
            out_path = self._write_cli_text_or_json(save_path, rendered, {"schema": "netgit.watch/1", **self._last_watch}, anon=anon)
            self.err(f"Saved watch telemetry: {out_path}")
        return 0

    # ------------------------------------------------------------------
    # Endpoint Security Posture
    # ------------------------------------------------------------------
    def _anonymize_text(self, text: str, snap: Snapshot | None = None) -> str:
        secrets: dict[str, str] = {}
        if self._report is not None:
            secrets.update(collect_secrets(self._report))
        elif snap is not None:
            if snap.computer.get("hostname"):
                secrets[snap.computer["hostname"]] = "HOST"
            if snap.computer.get("user"):
                secrets[snap.computer["user"]] = "USER"
            if snap.computer.get("domain"):
                secrets[snap.computer["domain"]] = "DOMAIN"
        return ReportAnonymizer(secrets).text(str(text or ""))

    def _collect_local_posture(self, snap: Snapshot) -> tuple[dict[str, str], list[_PostureFinding], list[dict[str, str]]]:
        """Strictly read-only unprivileged local endpoint posture assessment."""
        from .checks import ALL_CHECKS, Context
        from .scanner import run_check

        wanted = {"firewall", "services", "uptime", "hosts", "proxy", "vpn", "ports"}
        ctx = Context(self.runner, snap, ScanOptions())
        checks = {spec.check_id: run_check(spec, ctx) for spec in ALL_CHECKS if spec.check_id in wanted}
        findings: list[_PostureFinding] = []
        not_checked: list[dict[str, str]] = []

        def add_from_check(fid: str, title: str, res: CheckResult | None, *, crit_on_fail: bool = False):
            if res is None or res.status is Status.SKIP:
                not_checked.append({"title": title, "reason": res.summary if res else "Not evaluated"})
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
            findings.append(_PostureFinding(fid, title, sev, st, _sanitize_readonly_text(res.summary), ev))

        add_from_check("EP-FW", "Host Firewall Posture", checks.get("firewall"))
        add_from_check("EP-SVC", "Critical Network Services", checks.get("services"))
        add_from_check("EP-BOOT", "System Uptime & Pending Reboot", checks.get("uptime"))
        add_from_check("EP-HOSTS", "Hosts File Integrity", checks.get("hosts"), crit_on_fail=True)
        add_from_check("EP-PROXY", "Proxy Configuration", checks.get("proxy"))
        add_from_check("EP-VPN", "VPN / Tunnel Interfaces", checks.get("vpn"))
        add_from_check("EP-PORTS", "Outbound Port Policy", checks.get("ports"))

        # Linux read-only kernel / account security checks
        if getattr(self.runner, "platform", osinfo.SYSTEM) == "Linux":
            def read_opt(path: str) -> str | None:
                try:
                    return self.runner.read_text(path).strip()
                except OSError:
                    return None

            aslr = read_opt("/proc/sys/kernel/randomize_va_space")
            if aslr is not None:
                if aslr == "2":
                    findings.append(_PostureFinding("EP-LX-01", "Kernel ASLR", "PASS", "GOOD", "Full ASLR enabled (randomize_va_space=2).", f"randomize_va_space={aslr}"))
                elif aslr == "1":
                    findings.append(_PostureFinding("EP-LX-01", "Kernel ASLR", "MEDIUM", "BAD", "Partial ASLR enabled (randomize_va_space=1).", f"randomize_va_space={aslr}"))
                else:
                    findings.append(_PostureFinding("EP-LX-01", "Kernel ASLR", "HIGH", "BAD", "ASLR is disabled (randomize_va_space=0).", f"randomize_va_space={aslr}"))

            ptrace = read_opt("/proc/sys/kernel/yama/ptrace_scope")
            if ptrace is not None:
                if ptrace in ("1", "2", "3"):
                    findings.append(_PostureFinding("EP-LX-02", "Yama Ptrace Scope", "PASS", "GOOD", f"Ptrace restricted (ptrace_scope={ptrace}).", f"ptrace_scope={ptrace}"))
                else:
                    findings.append(_PostureFinding("EP-LX-02", "Yama Ptrace Scope", "MEDIUM", "BAD", "Unrestricted ptrace scope (ptrace_scope=0).", f"ptrace_scope={ptrace}"))

            passwd = read_opt("/etc/passwd")
            if passwd is not None:
                uid0 = []
                for line in passwd.splitlines():
                    cols = line.split(":")
                    if len(cols) >= 3 and cols[2] == "0":
                        uid0.append(cols[0])
                extra_uid0 = [u for u in uid0 if u != "root"]
                if extra_uid0:
                    findings.append(_PostureFinding("EP-LX-03", "Privileged UID 0 Accounts", "CRITICAL", "BAD",
                                                    f"Non-root account(s) share UID 0: {', '.join(extra_uid0)}.",
                                                    f"UID 0 entries: {', '.join(uid0)}"))
                elif uid0:
                    findings.append(_PostureFinding("EP-LX-03", "Privileged UID 0 Accounts", "PASS", "GOOD",
                                                    "Only root holds UID 0 in /etc/passwd.", "UID 0 entries: root"))

            ip_fwd = read_opt("/proc/sys/net/ipv4/ip_forward")
            if ip_fwd is not None:
                if ip_fwd == "0":
                    findings.append(_PostureFinding("EP-LX-04", "IPv4 Packet Forwarding", "PASS", "GOOD", "IPv4 forwarding disabled (ip_forward=0).", "ip_forward=0"))
                else:
                    findings.append(_PostureFinding("EP-LX-04", "IPv4 Packet Forwarding", "MEDIUM", "BAD", "IPv4 packet forwarding is enabled (ip_forward=1).", "ip_forward=1"))

        device = {
            "hostname": snap.computer.get("hostname") or osinfo.SYSTEM,
            "ip_address": snap.local_ip or "-",
            "os": snap.computer.get("os") or getattr(self.runner, "platform", osinfo.SYSTEM),
            "model": snap.computer.get("build") or "-",
        }
        return device, findings, not_checked

    def _render_endpoint_report(
        self,
        *,
        mode_label: str,
        device: dict[str, Any],
        counts: dict[str, int],
        severity_counts: dict[str, int],
        findings: Sequence[dict[str, Any]],
        not_checked_items: Sequence[dict[str, str]],
        duration_s: float = 0.0,
        note: str = "",
        anonymize: bool = True,
        snap: Snapshot | None = None,
    ) -> str:
        w, u, t = self.width, self.unicode, self.theme

        def mask(val: str) -> str:
            return self._anonymize_text(val, snap) if anonymize else str(val or "")

        dev_pairs = [
            ("Audit Mode", mode_label),
            ("Hostname", mask(device.get("hostname") or "-")),
            ("IP Address", mask(device.get("ip_address") or "-")),
            ("Operating System", mask(device.get("os") or "-")),
            ("Privilege", self._privilege_badge()),
            ("Checks Summary", f"GOOD {counts.get('good', 0)}  |  BAD {counts.get('bad', 0)}  |  NOT CHECKED {counts.get('not_checked', 0)}"),
            ("Severity Breakdown", (
                f"CRITICAL {severity_counts.get('critical', 0)}  |  HIGH {severity_counts.get('high', 0)}  |  "
                f"MEDIUM {severity_counts.get('medium', 0)}  |  LOW {severity_counts.get('low', 0)}"
            )),
            ("Duration", f"{duration_s:.1f} s"),
        ]
        if note:
            dev_pairs.append(("Coverage Note", note))

        blocks = [render_kv_panel("ENDPOINT SECURITY POSTURE", dev_pairs, width=w, unicode=u, theme=t)]

        # Sort findings strictly by severity: CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO -> PASS
        sorted_findings = sorted(
            findings,
            key=lambda f: (_SEV_RANK.get(str(f.get("severity") or "LOW").upper(), 9), str(f.get("id") or "")),
        )
        bad_findings = [f for f in sorted_findings if str(f.get("status") or "").upper() == "BAD"
                        or str(f.get("severity") or "").upper() in ("CRITICAL", "HIGH", "MEDIUM")]

        blocks.append(render_section("HIGH-PRIORITY & SECURITY FINDINGS (NO REMEDIATION COMMANDS)", width=w, unicode=u, theme=t))
        if bad_findings:
            rows = []
            levels = []
            for f in bad_findings:
                sev = str(f.get("severity") or "MEDIUM").upper()
                rows.append((
                    priority_badge(sev),
                    str(f.get("id") or "-"),
                    sev,
                    mask(str(f.get("title") or "")),
                    mask(_sanitize_readonly_text(str(f.get("description") or ""))),
                ))
                levels.append(sev)
            blocks.append(render_table(
                (
                    Column("Priority", min_width=8, max_width=10, wrap=False),
                    Column("ID", min_width=8, max_width=12, wrap=False),
                    Column("Severity", min_width=8, max_width=10, wrap=False),
                    Column("Check / Finding", min_width=16, max_width=24, wrap=True),
                    Column("Observed Posture Description", min_width=22, max_width=44, wrap=True),
                ),
                rows,
                row_levels=levels,
                max_width=w,
                unicode=u,
                theme=t,
            ))
        else:
            blocks.append(t.ok("  [OK] No insecure endpoint posture issues flagged."))

        # All evaluated items table (includes GOOD / INFO posture items)
        if len(sorted_findings) > len(bad_findings):
            all_rows = []
            all_levels = []
            for f in sorted_findings:
                sev = str(f.get("severity") or "PASS").upper()
                st = str(f.get("status") or "GOOD").upper()
                all_rows.append((
                    priority_badge(sev if st == "BAD" else st),
                    st,
                    str(f.get("id") or "-"),
                    mask(str(f.get("title") or "")),
                    mask(_sanitize_readonly_text(str(f.get("description") or ""))),
                ))
                all_levels.append(sev if st == "BAD" else st)
            blocks.append(render_section("ALL EVALUATED ENDPOINT CONTROLS", width=w, unicode=u, theme=t))
            blocks.append(render_table(
                (
                    Column("Priority", min_width=8, max_width=10, wrap=False),
                    Column("State", min_width=5, max_width=6, wrap=False),
                    Column("ID", min_width=8, max_width=12, wrap=False),
                    Column("Control", min_width=16, max_width=24, wrap=True),
                    Column("Observed Summary", min_width=22, max_width=44, wrap=True),
                ),
                all_rows,
                row_levels=all_levels,
                max_width=w,
                unicode=u,
                theme=t,
            ))

        # Proof of Concept / Read-Only Evidence excerpts
        pocs = [f for f in bad_findings if f.get("poc_text")]
        if pocs:
            poc_rows = [
                (priority_badge(str(f.get("severity") or "LOW").upper()),
                 f"{f.get('poc_id') or f.get('id')} ({mask(str(f.get('title') or ''))})",
                 mask(" ".join(str(f.get("poc_text") or "").splitlines())[:280]))
                for f in pocs[:15]
            ]
            blocks.append(render_section("READ-ONLY EVIDENCE / PROOF EXCERPTS", width=w, unicode=u, theme=t))
            blocks.append(render_table(
                (
                    Column("Priority", min_width=8, max_width=10, wrap=False),
                    Column("Reference", min_width=16, max_width=26, wrap=True),
                    Column("Observed Evidence", min_width=30, max_width=max(42, w - 44), wrap=True),
                ),
                poc_rows,
                row_levels=[str(f.get("severity") or "LOW").upper() for f in pocs[:15]],
                max_width=w,
                unicode=u,
                theme=t,
            ))

        if not_checked_items:
            nc_rows = [(mask(str(item.get("title") or "")), mask(str(item.get("reason") or "")))
                       for item in not_checked_items[:20]]
            blocks.append(render_section("CONTROLS NOT CHECKED", width=w, unicode=u, theme=t))
            blocks.append(render_table(
                (
                    Column("Control", min_width=18, max_width=32, wrap=True),
                    Column("Reason", min_width=28, max_width=max(38, w - 38), wrap=True),
                ),
                nc_rows,
                row_levels=["SKIP"] * len(nc_rows),
                max_width=w,
                unicode=u,
                theme=t,
            ))

        return "\n\n".join(blocks)

    def cmd_endpoint(
        self,
        *,
        suite: bool = False,
        posture_only: bool = False,
        report_html: str = "",
        label: str = "",
        anonymize: bool | None = None,
        save_path: str = "",
    ) -> int:
        anon = self.anonymize if anonymize is None else bool(anonymize)
        snap = self._collect_snapshot()

        if report_html:
            html_file = Path(report_html)
            if not html_file.is_file():
                self.err(f"Endpoint HTML report not found: {report_html}")
                return 2
            parsed = parse_endpoint_html(html_file.read_text(encoding="utf-8", errors="replace"))
            # Strictly strip remediation text from parsed EndpointCheck HTML findings
            findings = [{k: v for k, v in f.items() if k != "recommendation"} for f in parsed.get("findings", [])]
            sev_counts = parsed.get("severity_counts", {})
            bad = len(findings)
            not_checked_items = parsed.get("not_checked_items", [])
            rendered = self._render_endpoint_report(
                mode_label=f"Parsed EndpointCheck HTML ({html_file.name})",
                device=parsed.get("device", {}),
                counts={"good": 0, "bad": bad, "not_checked": len(not_checked_items)},
                severity_counts=sev_counts,
                findings=findings,
                not_checked_items=not_checked_items,
                anonymize=anon,
                snap=snap,
            )
            self.out(rendered)
            if save_path:
                self._write_cli_text_or_json(save_path, rendered, {
                    "schema": "netgit.endpoint/1", "anonymized": anon,
                    "device": parsed.get("device", {}), "severity_counts": sev_counts,
                    "findings": findings, "not_checked_items": not_checked_items,
                }, anon=anon)
            return 0

        if not posture_only:
            tools = locate_tools()
            if tools.available:
                def on_prog(p: dict[str, Any]):
                    done, tot = p.get("done", 0), p.get("total", tools.expected_checks)
                    cur = p.get("current", "")
                    if cur:
                        self.err(f"  [EP {done}/{tot}] {cur}")

                job = self.endpoint_job_cls(tools=tools, label=label, on_progress=on_prog)
                outcome = job.run()
                if outcome.ok:
                    self._last_endpoint = outcome
                    findings = [{k: v for k, v in f.items() if k != "recommendation"} for f in outcome.findings]
                    rendered = self._render_endpoint_report(
                        mode_label=f"Full EndpointCheck Suite ({outcome.checks_total} checks)",
                        device=outcome.device,
                        counts={"good": outcome.good, "bad": outcome.bad, "not_checked": outcome.not_checked},
                        severity_counts=outcome.severity_counts,
                        findings=findings,
                        not_checked_items=outcome.not_checked_items,
                        duration_s=outcome.duration_s,
                        anonymize=anon,
                        snap=snap,
                    )
                    self.out(rendered)
                    if save_path:
                        self._write_cli_text_or_json(save_path, rendered, {
                            "schema": "netgit.endpoint/1", "anonymized": anon,
                            "device": outcome.device, "severity_counts": outcome.severity_counts,
                            "good": outcome.good, "bad": outcome.bad, "not_checked": outcome.not_checked,
                            "findings": findings, "not_checked_items": outcome.not_checked_items,
                        }, anon=anon)
                    return 0
                if suite and not outcome.needs_admin:
                    self.err(f"Endpoint Security check could not complete: {outcome.error}")
                    return 1
                note = ("Elevated privileges are required for the full EndpointCheck suite; "
                        "displaying read-only unprivileged posture assessment instead.")
            else:
                note = "Bundled EndpointCheck scripts were unavailable; displaying read-only local posture assessment."
        else:
            note = "Unprivileged read-only local posture assessment."

        t0 = time.monotonic()
        device, posture_items, not_checked_items = self._collect_local_posture(snap)
        duration = round(time.monotonic() - t0, 2)
        sev_counts = {"total_issues": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
        good = bad = 0
        serialized: list[dict[str, Any]] = []
        for item in posture_items:
            if item.status == "BAD":
                bad += 1
                sev_counts["total_issues"] += 1
                key = item.severity.lower()
                if key in sev_counts:
                    sev_counts[key] += 1
            elif item.status == "GOOD":
                good += 1
            serialized.append({
                "id": item.fid,
                "title": item.title,
                "severity": item.severity,
                "status": item.status,
                "description": item.description,
                "poc_id": item.fid if item.status == "BAD" else "",
                "poc_text": item.evidence if item.status == "BAD" else "",
            })

        rendered = self._render_endpoint_report(
            mode_label="Read-Only Local Endpoint Posture",
            device=device,
            counts={"good": good, "bad": bad, "not_checked": len(not_checked_items)},
            severity_counts=sev_counts,
            findings=serialized,
            not_checked_items=not_checked_items,
            duration_s=duration,
            note=note,
            anonymize=anon,
            snap=snap,
        )
        self.out(rendered)
        if save_path:
            out_path = self._write_cli_text_or_json(save_path, rendered, {
                "schema": "netgit.endpoint/1", "anonymized": anon,
                "device": device, "severity_counts": sev_counts,
                "good": good, "bad": bad, "not_checked": len(not_checked_items),
                "findings": serialized, "not_checked_items": not_checked_items,
            }, anon=anon)
            self.err(f"Saved endpoint posture output: {out_path}")
        return 0

    # ------------------------------------------------------------------
    # Report Export, Compare & Verification
    # ------------------------------------------------------------------
    def _write_cli_text_or_json(self, save_path: str, text_output: str, json_obj: dict[str, Any], *, anon: bool) -> Path:
        import json
        from .export import _write

        path = Path(save_path)
        if path.suffix.lower() == ".json":
            if anon:
                json_obj = ReportAnonymizer(collect_secrets(self._report) if self._report else {}).apply(json_obj)
            content = json.dumps(json_obj, indent=2, ensure_ascii=False)
        else:
            content = strip_ansi(text_output) + "\n"
        _write(path, content.encode("utf-8"), anon)
        return path

    def save_scan_report(self, path: str, report, analysis, *, anonymize: bool | None = None) -> Path:
        from .export import _write

        anon = self.anonymize if anonymize is None else bool(anonymize)
        dest = Path(path)
        suffix = dest.suffix.lower()
        if suffix in (".json", ".html", ".htm", ".pdf"):
            return save_report(dest, report, analysis, anonymize=anon, include_remediation=False)
        # .txt (or default): write structured tabular read-only CLI report (ANSI-free, zero fixing commands)
        rendered = strip_ansi(self.format_scan_report(report, analysis, anonymize=anon)) + "\n"
        _write(dest, rendered.encode("utf-8"), anon)
        return dest

    def cmd_report(
        self,
        *,
        fmt: str = "txt",
        save_path: str = "",
        preset: str = "",
        modules: Sequence[str] | None = None,
        anonymize: bool | None = None,
    ) -> int:
        anon = self.anonymize if anonymize is None else bool(anonymize)
        if self._report is None or preset or modules:
            self.run_scan(preset=preset or ("it" if not modules else ""), modules=modules)
        rendered = self.format_scan_report(self._report, self._analysis, anonymize=anon)
        self.out(rendered)
        target = save_path
        if target:
            try:
                out_path = self.save_scan_report(target, self._report, self._analysis, anonymize=anon)
                self.err(f"Saved report ({'anonymized' if anon else 'raw'}): {out_path}")
            except ImportError as exc:
                self.err(f"Could not write {Path(target).suffix} report (optional dependency missing: {exc}).")
                return 1
        return 0

    def cmd_verify(self, file_path: str, sha256_expected: str = "") -> int:
        try:
            version, sums = ("", {}) if sha256_expected else published_checksums(self.http)
            result = verify_file(file_path, sums, sha256_expected, version)
        except (OSError, ConnectorError) as exc:
            self.err(f"Could not verify: {getattr(exc, 'strerror', None) or exc}")
            return 2

        lvl = "PASS" if result.ok else ("CRITICAL" if result.status == "mismatch" else "HIGH")
        rows = [
            ("File", str(file_path)),
            ("Status", f"{priority_badge(lvl)}  {result.status.upper()}"),
            ("Computed SHA-256", result.actual),
            ("Expected SHA-256", result.expected or "(none)"),
            ("Matched Asset", result.asset or "-"),
            ("Release Version", result.version or "-"),
            ("Verdict", result.message),
        ]
        self.out(render_kv_panel("SHA-256 FILE VERIFICATION", rows, width=self.width, unicode=self.unicode, theme=self.theme))
        # Preserve plain line compatible with automated callers
        self.out(f"{result.actual}  {file_path}\n{result.message}")
        return 0 if result.ok else 1

    def cmd_compare(self, left_path: str, right_path: str) -> int:
        try:
            left = load_report(left_path)
            right = load_report(right_path)
        except ValueError as exc:
            self.err(str(exc))
            return 1
        diffs = compare_reports(left, right)
        w, u, t = self.width, self.unicode, self.theme
        lsys, rsys = left.get("system") or {}, right.get("system") or {}
        pairs = [
            ("Baseline (Left)", f"{Path(left_path).name} — {lsys.get('hostname', 'Unknown')} ({lsys.get('local_ip', '-')})"),
            ("Target (Right)", f"{Path(right_path).name} — {rsys.get('hostname', 'Unknown')} ({rsys.get('local_ip', '-')})"),
            ("Differences", f"{len(diffs)} total ({sum(1 for d in diffs if d.important)} high-priority)"),
        ]
        if left.get("anonymized") or right.get("anonymized"):
            pairs.append(("Anonymization Note", "One or both reports are anonymized; masked placeholders do not match across hosts."))
        blocks = [render_kv_panel("REPORT COMPARISON", pairs, width=w, unicode=u, theme=t)]
        diff_rows = [
            (priority_badge("HIGH" if d.important else "INFO"), d.title, d.item, d.left, d.right)
            for d in diffs
        ]
        diff_levels = ["HIGH" if d.important else "INFO" for d in diffs]
        blocks.append(render_section("COMPARED DIFFERENCES", width=w, unicode=u, theme=t))
        blocks.append(render_table(
            (
                Column("Priority", min_width=8, max_width=10, wrap=False),
                Column("Check", min_width=16, max_width=24, wrap=True),
                Column("Attribute", min_width=12, max_width=18, wrap=True),
                Column("Baseline", min_width=14, max_width=22, wrap=True),
                Column("Target", min_width=14, max_width=22, wrap=True),
            ),
            diff_rows,
            row_levels=diff_levels,
            max_width=w,
            unicode=u,
            theme=t,
            empty_message="0 differences found between these two reports.",
        ))
        self.out("\n\n".join(blocks))
        return 0

    # ------------------------------------------------------------------
    # Extended Inspection Tools (Peers, Nmap, Wireshark, Release Check)
    # ------------------------------------------------------------------
    def cmd_peers(self, *, anonymize: bool | None = None) -> int:
        anon = self.anonymize if anonymize is None else bool(anonymize)
        try:
            peers = collect_peers(self.runner)
        except Exception as exc:
            self.err(f"Could not inspect active external peers: {exc}")
            return 1
        snap = self._collect_snapshot()
        rows = []
        levels = []
        for p in peers:
            ip = self._anonymize_text(p.ip, snap) if anon else p.ip
            ports = ", ".join(str(x) for x in sorted(p.ports)[:8]) or "-"
            procs = ", ".join(sorted(p.processes)[:4]) or "-"
            lvl = "HIGH" if p.count >= 5 else "INFO"
            rows.append((priority_badge(lvl), ip, str(p.count), ports, procs))
            levels.append(lvl)
        self.out(render_section("ACTIVE EXTERNAL PEERS (READ-ONLY)", width=self.width, unicode=self.unicode, theme=self.theme))
        self.out(render_table(
            (
                Column("Priority", min_width=8, max_width=10, wrap=False),
                Column("Public Peer", min_width=15, max_width=24, wrap=False),
                Column("Conns", min_width=5, max_width=7, align="right", wrap=False),
                Column("Remote Ports", min_width=12, max_width=22, wrap=True),
                Column("Process", min_width=12, max_width=24, wrap=True),
            ),
            rows,
            row_levels=levels,
            max_width=self.width,
            unicode=self.unicode,
            theme=self.theme,
            empty_message="No active external peers observed.",
        ))
        return 0

    def cmd_nmap(
        self,
        *,
        target: str = "",
        profile: str = "services",
        authorize: bool = False,
        confirm: bool = False,
        csv_path: str = "",
        anonymize: bool | None = None,
    ) -> int:
        from engine import nmap_tool as nmap
        from engine.builtin_scanner import default_target

        anon = self.anonymize if anonymize is None else bool(anonymize)
        nmap_path = nmap.find_nmap()
        w, u, t = self.width, self.unicode, self.theme
        if not target:
            snap = self._collect_snapshot()
            default_sub = default_target(snap.local_ip, snap.local_subnet) or "192.168.1.0/24"
            pairs = [
                ("Nmap Status", f"Installed ({nmap_path})" if nmap_path else "Not installed in trusted system directories"),
                ("Default Subnet", default_sub),
                ("Profiles", ", ".join(f"{k} ({p.label})" for k, p in nmap.PROFILES.items())),
            ]
            self.out(render_kv_panel("NMAP READ-ONLY INTEGRATION", pairs, width=w, unicode=u, theme=t))
            return 0

        if not nmap_path:
            self.err("Nmap is not installed in trusted system directories.")
            return 1
        if not authorize:
            self.err("Nmap scanning requires explicit target authorization (--authorize).")
            return 1
        prof = nmap.PROFILES.get(profile) or nmap.PROFILES["services"]
        try:
            targets = nmap.parse_targets(target)
        except ValueError as exc:
            self.err(str(exc))
            return 1
        if (prof.intrusive or nmap.has_public_target(targets)) and not confirm:
            self.err("Intrusive or public Nmap scans require explicit confirmation (--confirm).")
            return 1

        outcome = nmap.NmapScan(nmap_path, prof, targets).run()
        if outcome.error:
            self.err(outcome.error)
            return 1

        snap = self._collect_snapshot()
        rows = []
        levels = []
        for host in outcome.hosts:
            h_addr = self._anonymize_text(host.address, snap) if anon else host.address
            h_name = self._anonymize_text(host.hostname, snap) if anon and host.hostname else host.hostname
            if not host.ports:
                lvl = "CRITICAL" if host.vulnerable else "INFO"
                rows.append((priority_badge(lvl), h_addr, h_name or "-", "-", host.state, "-", "VULN" if host.vulnerable else "OK"))
                levels.append(lvl)
            for p in host.ports:
                lvl = "CRITICAL" if p.vulnerable else ("HIGH" if p.number in (21, 23, 3389) else "INFO")
                rows.append((priority_badge(lvl), h_addr, h_name or "-", f"{p.number}/{p.protocol}", p.state, f"{p.service} {p.version}".strip() or "-", "VULN" if p.vulnerable else "OK"))
                levels.append(lvl)
        self.out(render_section(f"NMAP RESULTS — {nmap.summarize(outcome.hosts)}", width=w, unicode=u, theme=t))
        self.out(render_table(
            (
                Column("Priority", min_width=8, max_width=10, wrap=False),
                Column("Address", min_width=14, max_width=20, wrap=False),
                Column("Hostname", min_width=12, max_width=20, wrap=True),
                Column("Port", min_width=8, max_width=10, wrap=False),
                Column("State", min_width=6, max_width=10, wrap=False),
                Column("Service", min_width=14, max_width=26, wrap=True),
                Column("Flag", min_width=4, max_width=6, wrap=False),
            ),
            rows,
            row_levels=levels,
            max_width=w,
            unicode=u,
            theme=t,
            empty_message="No live hosts discovered.",
        ))
        if csv_path:
            Path(csv_path).write_text(nmap.to_csv(outcome.hosts, anonymize=anon), encoding="utf-8")
            self.err(f"Saved Nmap CSV: {csv_path}")
        return 0

    def cmd_wireshark(
        self,
        *,
        list_ifaces: bool = False,
        pcap_path: str = "",
        device: str = "",
        filter_key: str = "all",
        duration: int = 10,
        authorize: bool = False,
        anonymize: bool | None = None,
    ) -> int:
        from engine import wireshark_tool as ws

        anon = self.anonymize if anonymize is None else bool(anonymize)
        tools = ws.find_tools()
        w, u, t = self.width, self.unicode, self.theme

        if not list_ifaces and not pcap_path and not device:
            pairs = [
                ("TShark / Dumpcap", f"Installed ({tools.tshark})" if tools else "Not installed in trusted system directories"),
                ("Filters", ", ".join(f"{k} ({f.label})" for k, f in ws.FILTERS.items())),
                ("Durations", ", ".join(f"{d}s" for d in ws.DURATIONS)),
            ]
            self.out(render_kv_panel("WIRESHARK / TSHARK READ-ONLY INTEGRATION", pairs, width=w, unicode=u, theme=t))
            return 0

        if not tools:
            self.err("Wireshark / tshark is not installed in trusted system directories.")
            return 1

        if list_ifaces:
            try:
                ifaces = ws.list_interfaces(tools)
            except RuntimeError as exc:
                self.err(str(exc))
                return 1
            rows = [(i.device, i.name) for i in ifaces]
            self.out(render_section("CAPTURE INTERFACES", width=w, unicode=u, theme=t))
            self.out(render_table((Column("Device", 14, 32), Column("Name", 20, 50)), rows, max_width=w, unicode=u, theme=t))
            return 0

        target_pcap: Path | None = Path(pcap_path) if pcap_path else None
        if device:
            if not authorize:
                self.err("Packet capture requires explicit authorization (--authorize).")
                return 1
            chosen = ws.FILTERS.get(filter_key) or ws.FILTERS["all"]
            target_pcap = ws.new_capture_path(chosen.key)
            err = ws.Capture(tools, device, chosen, int(duration), target_pcap).run()
            if err:
                self.err(err)
                return 1

        if target_pcap is None or not target_pcap.is_file():
            self.err("Specify an existing --pcap file or capture --device.")
            return 1

        packets = ws.decode(tools, target_pcap)
        insights = ws.analyze_packets(packets, filter_key if filter_key in ws.FILTERS else "all")
        snap = self._collect_snapshot()
        rows = []
        levels = []
        for r in insights:
            lvl = "CRITICAL" if r.status is Status.FAIL else ("HIGH" if r.status is Status.WARN else r.status.value)
            summary = self._anonymize_text(r.summary, snap) if anon else r.summary
            rows.append((priority_badge(lvl), r.status.value, r.title, _sanitize_readonly_text(summary)))
            levels.append(lvl)
        self.out(render_section(f"PACKET ANALYSIS — {ws.headline(insights)}", width=w, unicode=u, theme=t))
        self.out(render_table(
            (
                Column("Priority", min_width=8, max_width=10, wrap=False),
                Column("Status", min_width=6, max_width=8, wrap=False),
                Column("Insight", min_width=16, max_width=28, wrap=True),
                Column("Observed Finding", min_width=28, max_width=max(42, w - 48), wrap=True),
            ),
            rows,
            row_levels=levels,
            max_width=w,
            unicode=u,
            theme=t,
        ))
        return 0

    def cmd_update(self) -> int:
        try:
            upd = check_for_update(self.http)
        except ConnectorError as exc:
            self.err(f"Could not check updates: {exc}")
            return 2
        pairs = [("Installed Version", f"v{__version__}")]
        if upd is None:
            pairs.append(("Release Status", "Up to date (no newer published release found)."))
        else:
            pairs.extend([
                ("Latest Version", f"v{upd.version}"),
                ("Release URL", upd.url),
                ("Published Checksums", str(len(upd.checksums))),
            ])
        self.out(render_kv_panel("NETGIT RELEASE CHECK (READ-ONLY)", pairs, width=self.width, unicode=self.unicode, theme=self.theme))
        return 0

    # ------------------------------------------------------------------
    # Interactive Menus (1, 2, 3... and A, B, C...)
    # ------------------------------------------------------------------
    def show_main_menu(self) -> None:
        numbered = [
            ("1", "Diagnostics & Preset Scan", "Run full or preset L1-L7 network scan"),
            ("2", "Module & Layer Selector", "Pick individual modules 1-11 & targets"),
            ("3", "Topology & Host/Device Info", "Device class, gateway, routes & ARP"),
            ("4", "Watch Telemetry", "Latency, jitter, loss & speed sampling"),
            ("5", "Endpoint Security Posture", "EndpointCheck suite & posture summary"),
            ("6", "Generate & Export Report", "Structured TXT / JSON / HTML / PDF"),
            ("7", "Compare Two JSON Reports", "Baseline vs target diff table"),
            ("8", "Verify File Checksum (SHA-256)", "Check file against release checksums"),
            ("9", "Extended Inspection Tools", "Nmap, TShark/PCAP, Peers, Updates"),
        ]
        anon_tag = "ON" if self.anonymize else "OFF"
        lettered = [
            ("A", "Quick Scan: IT Support (Default)"),
            ("B", "Quick Scan: Network Engineer"),
            ("C", "Quick Scan: Topology & Path"),
            ("D", "Quick Scan: Security Audit"),
            ("E", "Quick Scan: Select All Modules"),
            ("R", "View Latest Scan Report Tables"),
            ("T", f"Toggle Anonymization [{anon_tag}]"),
            ("H", "CLI Help & Subcommand Reference"),
            ("Q", "Quit NetGit CLI"),
        ]
        self.out("")
        self.out(render_menu("MAIN MENU — Choose [1-9] or [A-E, R, T, H, Q]", numbered, lettered,
                             width=min(78, self.width), unicode=self.unicode, theme=self.theme))

    def _ask_yes_no(self, message: str, default: bool = False) -> bool:
        suffix = "[Y/n]" if default else "[y/N]"
        ans = self.prompt(f"{message} {suffix}: ").strip().lower()
        if not ans:
            return default
        return ans in ("y", "yes")

    def _run_preset_interactive(self, preset_key: str) -> None:
        mods = set(PRESETS[preset_key][1])
        auth_sweep = False
        if "sweep" in mods:
            auth_sweep = self._ask_yes_no(
                "Port & LAN Sweep sends discovery probes on the local private subnet. Authorized?",
                default=False,
            )
            if not auth_sweep:
                self.err("LAN Sweep declined; running remaining selected modules without sweep.")
                mods.discard("sweep")
        if not mods:
            return
        report, analysis = self.run_scan(modules=list(mods), authorize_sweep=auth_sweep)
        self.out(self.format_scan_report(report, analysis))

    def _menu_scan_presets(self) -> None:
        numbered = [
            ("1", "IT Support (Default)", "Physical, IP/DHCP, DNS, Services"),
            ("2", "Network Engineer", "IT Support + Path-MTU, Latency, VLAN, Topology"),
            ("3", "Topology & Path", "Physical, IP, Path-MTU, VLAN, Topology"),
            ("4", "Security Audit", "DNS, LAN Sweep, TLS/DPI, HTTP/DNS Audit"),
            ("5", "Select All Modules", "All 11 diagnostic & security modules"),
            ("6", "Custom Module & Layer Picker", "Choose specific modules or L1-L7 layers"),
        ]
        lettered = [
            ("A", "Run IT Support (Default)"),
            ("B", "Run Network Engineer"),
            ("C", "Run Topology & Path"),
            ("D", "Run Security Audit"),
            ("E", "Run Select All Modules"),
            ("M", "Back to Main Menu"),
        ]
        self.out(render_menu("DIAGNOSTIC SCAN PRESETS", numbered, lettered,
                             width=min(78, self.width), unicode=self.unicode, theme=self.theme))
        choice = self.prompt("Select scan option [1-6, A-E, M]: ").strip().upper()
        mapping = {
            "1": "it", "A": "it",
            "2": "network", "B": "network",
            "3": "topology", "C": "topology",
            "4": "security", "D": "security",
            "5": "all", "E": "all",
        }
        if choice in ("M", "0", "Q", ""):
            return
        if choice == "6":
            self._menu_module_selector()
            return
        if choice in mapping:
            self._run_preset_interactive(mapping[choice])
        else:
            self.err(f"Unrecognized scan option: {choice!r}")

    def _menu_module_selector(self) -> None:
        selected = set(IT_DEFAULT)
        targets = {"smb_host": "", "rdp_host": "", "sweep": "", "tls": "", "sites": ""}
        while True:
            plat_name = getattr(self.runner, "platform", osinfo.SYSTEM)
            rows = []
            for idx, mod in enumerate(MODULES, 1):
                mark = "[x]" if mod.key in selected else "[ ]"
                chk_desc = f"{len(mod.check_ids)} checks" + (f" + {mod.stage}" if mod.stage else "")
                rows.append((str(idx), mark, mod.group, mod.key, _module_display_label(mod.label, plat_name), chk_desc))
            self.out(render_section("MODULE & LAYER SELECTOR", width=self.width, unicode=self.unicode, theme=self.theme))
            self.out(render_table(
                (
                    Column("#", min_width=2, max_width=3, align="right", wrap=False),
                    Column("Sel", min_width=3, max_width=4, wrap=False),
                    Column("Group", min_width=10, max_width=12, wrap=False),
                    Column("Key", min_width=8, max_width=10, wrap=False),
                    Column("Module", min_width=20, max_width=34, wrap=True),
                    Column("Scope", min_width=12, max_width=18, wrap=False),
                ),
                rows,
                max_width=self.width,
                unicode=self.unicode,
                theme=self.theme,
            ))
            self.out("Options: [1-11] toggle modules (e.g. '1,2,3') | [A-E] load preset | [L1..L5] run layer | [T] targets | [R] run | [M] back")
            raw = self.prompt("Selection: ").strip()
            if not raw:
                continue
            up = raw.upper()
            if up in ("M", "B", "Q", "0"):
                return
            preset_map = {"A": "it", "B": "network", "C": "topology", "D": "security", "E": "all"}
            if up in preset_map:
                selected = set(PRESETS[preset_map[up]][1])
                continue
            if up in LAYER_ALIASES:
                layer = LAYER_ALIASES[up]
                report, analysis = self.run_scan(layers=[layer])
                self.out(self.format_scan_report(report, analysis))
                return
            if up == "T":
                targets["smb_host"] = self.prompt("Optional SMB host (Enter to skip): ").strip()
                targets["rdp_host"] = self.prompt("Optional RDP host (Enter to skip): ").strip()
                targets["sweep"] = self.prompt("Optional Sweep CIDR (Enter for active subnet): ").strip()
                targets["tls"] = self.prompt("Optional TLS host[:port] (Enter to skip): ").strip()
                targets["sites"] = self.prompt("Optional web headers site (Enter to skip): ").strip()
                continue
            if up == "R":
                if not selected:
                    self.err("Select at least one module first.")
                    continue
                auth = False
                if "sweep" in selected:
                    auth = self._ask_yes_no("Authorized to run Port & LAN Sweep on the local subnet?", default=False)
                    if not auth:
                        selected.discard("sweep")
                if not selected:
                    continue
                try:
                    report, analysis = self.run_scan(
                        modules=list(selected),
                        smb_host=targets["smb_host"],
                        rdp_host=targets["rdp_host"],
                        sweep_target=targets["sweep"],
                        tls_target=targets["tls"],
                        sites=targets["sites"],
                        authorize_sweep=auth,
                    )
                    self.out(self.format_scan_report(report, analysis))
                except ValueError as exc:
                    self.err(str(exc))
                return
            # Toggle one or more numbered modules
            toggled = False
            for part in re.split(r"[\s,]+", raw):
                if part.isdigit():
                    num = int(part)
                    if 1 <= num <= len(MODULES):
                        key = MODULES[num - 1].key
                        if key in selected:
                            selected.remove(key)
                        else:
                            selected.add(key)
                        toggled = True
            if not toggled:
                self.err(f"Unrecognized input: {raw!r}")

    def _menu_watch(self) -> None:
        default_str = ", ".join(self._default_watch_targets())
        raw_t = self.prompt(f"Watch targets [{default_str}]: ").strip()
        raw_n = self.prompt("Sample count [5]: ").strip()
        raw_i = self.prompt("Interval seconds [0.5]: ").strip()
        targets = [x for x in re.split(r"[\s,]+", raw_t) if x] if raw_t else None
        try:
            samples = int(raw_n) if raw_n else 5
            interval = float(raw_i) if raw_i else 0.5
            self.cmd_watch(targets=targets, samples=samples, interval=interval)
        except ValueError as exc:
            self.err(f"Invalid watch input: {exc}")

    def _menu_endpoint(self) -> None:
        numbered = [
            ("1", "Run EndpointCheck Suite", "Full 66 Linux / 65 Windows checks (needs root/admin)"),
            ("2", "Read-Only Local Posture Summary", "Unprivileged security & kernel posture inspection"),
            ("3", "Inspect Saved Endpoint HTML Report", "Parse & highlight findings from EndpointReport HTML"),
        ]
        lettered = [
            ("A", f"Toggle Anonymization [{'ON' if self.anonymize else 'OFF'}]"),
            ("B", "Back to Main Menu"),
        ]
        self.out(render_menu("ENDPOINT SECURITY POSTURE", numbered, lettered,
                             width=min(78, self.width), unicode=self.unicode, theme=self.theme))
        choice = self.prompt("Select option [1-3, A, B]: ").strip().upper()
        if choice in ("B", "M", "0", "Q", ""):
            return
        if choice == "A":
            self.anonymize = not self.anonymize
            self.out(f"Anonymization set to: {'ON' if self.anonymize else 'OFF'}")
            return
        if choice == "1":
            lbl = self.prompt("Optional endpoint label (Enter to skip): ").strip()
            self.cmd_endpoint(suite=True, label=lbl)
        elif choice == "2":
            self.cmd_endpoint(posture_only=True)
        elif choice == "3":
            path = self.prompt("Path to EndpointReport HTML file: ").strip()
            if path:
                self.cmd_endpoint(report_html=path)
        else:
            self.err(f"Unrecognized option: {choice!r}")

    def _menu_report(self) -> None:
        numbered = [
            ("1", "Display Structured Terminal Report", "View overview, spotlight & layer tables"),
            ("2", "Export Text Report (.txt)", "Save structured read-only text report"),
            ("3", "Export JSON Report (.json)", "Save schema netgit.report/1 JSON"),
            ("4", "Export HTML Report (.html)", "Save standalone printable HTML report"),
            ("5", "Export PDF Report (.pdf)", "Save formatted PDF report"),
        ]
        lettered = [
            ("A", f"Toggle Anonymization [{'ON' if self.anonymize else 'OFF'}]"),
            ("B", "Back to Main Menu"),
        ]
        self.out(render_menu("REPORT GENERATION & EXPORT", numbered, lettered,
                             width=min(78, self.width), unicode=self.unicode, theme=self.theme))
        choice = self.prompt("Select option [1-5, A, B]: ").strip().upper()
        if choice in ("B", "M", "0", "Q", ""):
            return
        if choice == "A":
            self.anonymize = not self.anonymize
            self.out(f"Anonymization set to: {'ON' if self.anonymize else 'OFF'}")
            return
        fmt_map = {"2": "txt", "3": "json", "4": "html", "5": "pdf"}
        if choice == "1":
            self.cmd_report(fmt="", save_path="")
        elif choice in fmt_map:
            ext = fmt_map[choice]
            default_name = default_filename(ext)
            dest = self.prompt(f"Output path [{default_name}]: ").strip() or default_name
            self.cmd_report(fmt=ext, save_path=dest)
        else:
            self.err(f"Unrecognized option: {choice!r}")

    def _menu_compare(self) -> None:
        left = self.prompt("Baseline JSON report path: ").strip()
        right = self.prompt("Target JSON report path: ").strip()
        if left and right:
            self.cmd_compare(left, right)
        else:
            self.err("Both baseline and target report paths are required.")

    def _menu_verify(self) -> None:
        path = self.prompt("File path to verify (SHA-256): ").strip()
        if not path:
            return
        expected = self.prompt("Expected SHA-256 (Enter to check latest GitHub release): ").strip()
        self.cmd_verify(path, expected)

    def _menu_extended(self) -> None:
        numbered = [
            ("1", "Nmap Detection & Read-Only Scan", "Inspect installed nmap or scan target"),
            ("2", "Wireshark / TShark & PCAP Decode", "Inspect tshark interfaces or analyze .pcap"),
            ("3", "Active External Peers Summary", "Read-only established public peers"),
            ("4", "Check Latest NetGit Release", "Read-only GitHub release check"),
        ]
        lettered = [("B", "Back to Main Menu")]
        self.out(render_menu("EXTENDED INSPECTION TOOLS", numbered, lettered,
                             width=min(78, self.width), unicode=self.unicode, theme=self.theme))
        choice = self.prompt("Select option [1-4, B]: ").strip().upper()
        if choice in ("B", "M", "0", "Q", ""):
            return
        if choice == "1":
            tgt = self.prompt("Nmap target (Enter for detection info only): ").strip()
            if not tgt:
                self.cmd_nmap()
                return
            prof = self.prompt("Profile [discovery/services/vuln] (default services): ").strip() or "services"
            auth = self._ask_yes_no("Confirm authorization to scan this target?", default=False)
            conf = auth and self._ask_yes_no("Confirm proceeding if intrusive/public?", default=False)
            self.cmd_nmap(target=tgt, profile=prof, authorize=auth, confirm=conf)
        elif choice == "2":
            pcap = self.prompt("PCAP file path to analyze (Enter for tshark status/interfaces): ").strip()
            if pcap:
                fkey = self.prompt("Filter view [all/dns/dhcp/arp/tcp] (default all): ").strip() or "all"
                self.cmd_wireshark(pcap_path=pcap, filter_key=fkey)
            else:
                self.cmd_wireshark()
        elif choice == "3":
            self.cmd_peers()
        elif choice == "4":
            self.cmd_update()
        else:
            self.err(f"Unrecognized option: {choice!r}")

    def show_cli_help(self) -> None:
        pairs = [
            ("Interactive Mode", "netgit-cli / python cli.py  (menus with 1-9 & A-Q)"),
            ("Direct Scan", "python cli.py scan [--preset it|network|topology|security|all] [--modules ...] [--layers ...] [--save FILE]"),
            ("Modules / Layers", "python cli.py modules"),
            ("Topology & Device", "python cli.py topology [--refresh] [--no-anonymize] [--save FILE]"),
            ("Watch Telemetry", "python cli.py watch [--targets IP,...] [--samples 5] [--interval 0.5] [--save FILE]"),
            ("Endpoint Security", "python cli.py endpoint [--suite | --posture | --report-html FILE] [--save FILE]"),
            ("Report Export", "python cli.py report [--format txt|json|html|pdf] [--save FILE] [--no-anonymize]"),
            ("Compare Reports", "python cli.py compare BASELINE.json TARGET.json"),
            ("Verify Checksum", "python cli.py verify FILE [--sha256 HEX]"),
            ("Extended Tools", "python cli.py peers | nmap | wireshark | update"),
            ("Strict Read-Only", "Inspection and reporting only — zero fix commands or repair steps emitted."),
        ]
        self.out(render_kv_panel("NETGIT CLI COMMAND & OPTION REFERENCE", pairs, width=self.width, unicode=self.unicode, theme=self.theme))

    def handle_choice(self, raw_choice: str) -> bool:
        """Process one menu selection. Returns False when the user chooses to quit."""
        choice = raw_choice.strip().upper()
        if not choice:
            return True
        if choice in ("Q", "0", "QUIT", "EXIT"):
            return False
        if choice == "1":
            self._menu_scan_presets()
        elif choice == "2":
            self._menu_module_selector()
        elif choice == "3":
            self.cmd_topology()
        elif choice == "4":
            self._menu_watch()
        elif choice == "5":
            self._menu_endpoint()
        elif choice == "6":
            self._menu_report()
        elif choice == "7":
            self._menu_compare()
        elif choice == "8":
            self._menu_verify()
        elif choice == "9":
            self._menu_extended()
        elif choice in ("A", "B", "C", "D", "E"):
            preset_key = dict((k, pk) for k, pk, _ in PRESET_KEYS_LETTER)[choice]
            self._run_preset_interactive(preset_key)
        elif choice == "R":
            if self._report is None:
                self.err("No scan results in this session yet. Select [1] or [A-E] to run a scan.")
            else:
                self.out(self.format_scan_report(self._report, self._analysis))
        elif choice == "T":
            self.anonymize = not self.anonymize
            self.out(f"Report anonymization is now {'ON (default)' if self.anonymize else 'OFF (raw)'}.")
        elif choice == "H":
            self.show_cli_help()
        else:
            self.err(f"Unknown option {raw_choice!r}. Enter 1-9, A-E, R, T, H, or Q.")
        return True

    def run_interactive(self) -> int:
        self.print_banner()
        while True:
            self.show_main_menu()
            try:
                choice = self.prompt("Select option [1-9, A-E, R, T, H, Q]: ")
            except (EOFError, KeyboardInterrupt):
                self.out("")
                break
            try:
                if not self.handle_choice(choice):
                    break
            except (EOFError, KeyboardInterrupt):
                self.out("")
                break
            except Exception as exc:
                self.err(f"Error: {exc}")
        return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description="NetGit Linux-ready read-only network diagnostics, topology, telemetry & posture CLI",
    )
    parser.add_argument("--no-anonymize", action="store_true", help="keep real hostnames, IPs and MACs in reports")
    parser.add_argument("--anonymize", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--no-color", action="store_true", help="disable ANSI terminal colors")
    parser.add_argument("--color", action="store_true", help="force ANSI terminal colors")
    parser.add_argument("--no-banner", action="store_true", help="suppress startup banner on subcommands")
    parser.add_argument("--width", type=int, default=None, help="terminal column width override")

    # Top-level direct scan compatibility flags (legacy python cli.py --save ... / --scan)
    parser.add_argument("--scan", action="store_true", help="run non-interactive diagnostic scan directly")
    parser.add_argument("--interactive", "-i", action="store_true", help="launch interactive numbered/lettered menu")
    parser.add_argument("--choice", default="", help="execute a main menu option (1-9 or A-Q) directly")
    parser.add_argument("--preset", default="", help="scan preset: it, network, topology, security, all")
    parser.add_argument("--modules", default="", help="comma-separated module keys")
    parser.add_argument("--layers", default="", help="comma-separated layers: LINK,IP,OS,APP,SEC")
    parser.add_argument("--save", default="", help="write report to .txt, .json, .html or .pdf")
    parser.add_argument("--smb-host", default="", help="file server to test on TCP 445")
    parser.add_argument("--rdp-host", default="", help="host to test on TCP 3389")
    parser.add_argument("--sweep-target", default="", help="private CIDR/IP for sweep module")
    parser.add_argument("--tls-target", default="", help="extra host[:port] for TLS audit")
    parser.add_argument("--site", default="", help="extra website host for HTTP security header audit")
    parser.add_argument("--authorize-sweep", action="store_true", help="authorize Port & LAN Sweep module")

    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="run diagnostic checks and show highlighted tables")
    p_scan.add_argument("--preset", default=argparse.SUPPRESS)
    p_scan.add_argument("--modules", default=argparse.SUPPRESS)
    p_scan.add_argument("--layers", default=argparse.SUPPRESS)
    p_scan.add_argument("--smb-host", default=argparse.SUPPRESS)
    p_scan.add_argument("--rdp-host", default=argparse.SUPPRESS)
    p_scan.add_argument("--sweep-target", default=argparse.SUPPRESS)
    p_scan.add_argument("--tls-target", default=argparse.SUPPRESS)
    p_scan.add_argument("--site", default=argparse.SUPPRESS)
    p_scan.add_argument("--authorize-sweep", action="store_true", default=argparse.SUPPRESS)
    p_scan.add_argument("--save", default=argparse.SUPPRESS)
    p_scan.add_argument("--no-anonymize", action="store_true", default=argparse.SUPPRESS)

    sub.add_parser("modules", help="list available NetGit modules, layers, and presets")

    p_topo = sub.add_parser("topology", help="show host/device classification, routes, and ARP neighbor map")
    p_topo.add_argument("--refresh", action="store_true")
    p_topo.add_argument("--save", default=argparse.SUPPRESS)
    p_topo.add_argument("--no-anonymize", action="store_true", default=argparse.SUPPRESS)

    p_watch = sub.add_parser("watch", help="sample latency, jitter, packet loss, and interface throughput")
    p_watch.add_argument("--targets", default="", help="comma/space-separated targets (max 6)")
    p_watch.add_argument("--samples", type=int, default=5)
    p_watch.add_argument("--interval", type=float, default=0.5)
    p_watch.add_argument("--save", default=argparse.SUPPRESS)
    p_watch.add_argument("--no-anonymize", action="store_true", default=argparse.SUPPRESS)

    p_ep = sub.add_parser("endpoint", help="run or inspect Endpoint Security posture checks")
    p_ep.add_argument("--suite", action="store_true", help="require full EndpointCheck suite")
    p_ep.add_argument("--posture", action="store_true", help="run unprivileged read-only posture summary")
    p_ep.add_argument("--report-html", default="", help="inspect an existing EndpointReport HTML file")
    p_ep.add_argument("--label", default="", help="optional system label")
    p_ep.add_argument("--save", default=argparse.SUPPRESS)
    p_ep.add_argument("--no-anonymize", action="store_true", default=argparse.SUPPRESS)

    p_rep = sub.add_parser("report", help="generate structured read-only scan report")
    p_rep.add_argument("--format", choices=("txt", "json", "html", "pdf"), default="txt")
    p_rep.add_argument("--save", default=argparse.SUPPRESS)
    p_rep.add_argument("--preset", default=argparse.SUPPRESS)
    p_rep.add_argument("--modules", default=argparse.SUPPRESS)
    p_rep.add_argument("--no-anonymize", action="store_true", default=argparse.SUPPRESS)

    p_cmp = sub.add_parser("compare", help="compare two NetGit JSON reports")
    p_cmp.add_argument("left", help="baseline JSON report")
    p_cmp.add_argument("right", help="target JSON report")

    p_ver = sub.add_parser("verify", help="verify a downloaded file's SHA-256 checksum")
    p_ver.add_argument("file", help="path to file to verify")
    p_ver.add_argument("--sha256", default="", help="expected SHA-256 hex digest")

    p_peers = sub.add_parser("peers", help="inspect active external TCP/neighbor peers")
    p_peers.add_argument("--no-anonymize", action="store_true", default=argparse.SUPPRESS)

    p_nmap = sub.add_parser("nmap", help="detect Nmap or run authorized read-only Nmap scan")
    p_nmap.add_argument("--target", default="")
    p_nmap.add_argument("--profile", choices=("discovery", "services", "vuln"), default="services")
    p_nmap.add_argument("--authorize", action="store_true")
    p_nmap.add_argument("--confirm", action="store_true")
    p_nmap.add_argument("--csv", default="")
    p_nmap.add_argument("--no-anonymize", action="store_true", default=argparse.SUPPRESS)

    p_ws = sub.add_parser("wireshark", help="detect tshark/dumpcap, decode .pcap, or run authorized capture")
    p_ws.add_argument("--interfaces", action="store_true")
    p_ws.add_argument("--pcap", default="")
    p_ws.add_argument("--device", default="")
    p_ws.add_argument("--filter", default="all", choices=("all", "dns", "dhcp", "arp", "tcp"))
    p_ws.add_argument("--duration", type=int, default=10)
    p_ws.add_argument("--authorize", action="store_true")
    p_ws.add_argument("--no-anonymize", action="store_true", default=argparse.SUPPRESS)

    sub.add_parser("update", help="check GitHub for a newer NetGit release")
    sub.add_parser("menu", help="launch the interactive numbered/lettered CLI menu")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    runner: Runner | None = None,
    http: Http | None = None,
    engines=None,
    endpoint_job_cls=EndpointJob,
    stdin=None,
    stdout=None,
    stderr=None,
    input_fn: Callable[[str], str] | None = None,
) -> int:
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr
    if hasattr(out_stream, "reconfigure"):
        try:
            out_stream.reconfigure(errors="replace")
        except Exception:
            pass

    parser = _build_parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else list(argv))
    color = False if args.no_color else (True if args.color else None)
    anonymize = not getattr(args, "no_anonymize", False)

    session = CliSession(
        runner=runner,
        http=http,
        engines=engines,
        endpoint_job_cls=endpoint_job_cls,
        stdin=stdin,
        stdout=out_stream,
        stderr=err_stream,
        anonymize=anonymize,
        color=color,
        width=args.width,
        input_fn=input_fn,
    )

    if args.command == "verify":
        if not args.no_banner:
            session.print_banner()
        return session.cmd_verify(args.file, args.sha256)

    if args.command == "menu" or args.interactive:
        return session.run_interactive()

    if args.choice:
        if not args.no_banner:
            session.print_banner()
        session.handle_choice(args.choice)
        return 0

    direct_scan_flags = any([
        args.scan, args.save, args.preset, args.modules, args.layers,
        args.smb_host, args.rdp_host, args.sweep_target, args.tls_target, args.site,
    ])

    if args.command is None and not direct_scan_flags:
        return session.run_interactive()

    if not args.no_banner:
        session.print_banner()

    try:
        if args.command == "modules":
            plat_name = getattr(session.runner, "platform", osinfo.SYSTEM)
            rows = [
                (str(i), m.group, m.key, _module_display_label(m.label, plat_name),
                 f"{len(m.check_ids)} checks" + (f" + {m.stage}" if m.stage else ""))
                for i, m in enumerate(MODULES, 1)
            ]
            session.out(render_section("AVAILABLE DIAGNOSTIC MODULES", width=session.width, unicode=session.unicode, theme=session.theme))
            session.out(render_table(
                (Column("#", 2, 3, "right", False), Column("Group", 10, 14, wrap=False),
                 Column("Key", 8, 12, wrap=False), Column("Label", 20, 34), Column("Coverage", 12, 20, wrap=False)),
                rows, max_width=session.width, unicode=session.unicode, theme=session.theme,
            ))
            preset_rows = [(letter, pkey, label, ", ".join(PRESETS[pkey][1])) for letter, pkey, label in PRESET_KEYS_LETTER]
            session.out("\n" + render_section("PRESETS & LAYER FILTERS", width=session.width, unicode=session.unicode, theme=session.theme))
            session.out(render_table(
                (Column("Opt", 3, 4, wrap=False), Column("Preset", 8, 10, wrap=False),
                 Column("Label", 18, 26), Column("Modules", 24, 48)),
                preset_rows, max_width=session.width, unicode=session.unicode, theme=session.theme,
            ))
            return 0

        if args.command == "topology":
            return session.cmd_topology(anonymize=anonymize, refresh=args.refresh, save_path=args.save)

        if args.command == "watch":
            t_list = [x for x in re.split(r"[\s,]+", args.targets) if x] if args.targets else None
            return session.cmd_watch(targets=t_list, samples=args.samples, interval=args.interval,
                                     anonymize=anonymize, save_path=args.save)

        if args.command == "endpoint":
            return session.cmd_endpoint(
                suite=args.suite, posture_only=args.posture, report_html=args.report_html,
                label=args.label, anonymize=anonymize, save_path=args.save,
            )

        if args.command == "report":
            mods = _parse_modules_arg(args.modules) if args.modules else None
            return session.cmd_report(fmt=args.format, save_path=args.save, preset=args.preset,
                                      modules=mods, anonymize=anonymize)

        if args.command == "compare":
            return session.cmd_compare(args.left, args.right)

        if args.command == "peers":
            return session.cmd_peers(anonymize=anonymize)

        if args.command == "nmap":
            return session.cmd_nmap(
                target=args.target, profile=args.profile, authorize=args.authorize,
                confirm=args.confirm, csv_path=args.csv, anonymize=anonymize,
            )

        if args.command == "wireshark":
            return session.cmd_wireshark(
                list_ifaces=args.interfaces, pcap_path=args.pcap, device=args.device,
                filter_key=args.filter, duration=args.duration, authorize=args.authorize, anonymize=anonymize,
            )

        if args.command == "update":
            return session.cmd_update()

        # `scan` subcommand or legacy top-level flags (--scan / --save / --preset / etc.)
        mods = _parse_modules_arg(args.modules) if args.modules else None
        layers = _parse_layers_arg(args.layers) if args.layers else None
        if args.command is None and not args.preset and not mods and not layers:
            # Legacy `python cli.py --save ...` ran all core checks
            from .checks import ALL_CHECKS
            checks = ALL_CHECKS
            stages = []
            opts = ScanOptions(smb_host=args.smb_host, rdp_host=args.rdp_host)
            if opts.smb_host and not is_valid_target(opts.smb_host):
                raise ValueError(f"Invalid SMB host target: {opts.smb_host!r}")
            if opts.rdp_host and not is_valid_target(opts.rdp_host):
                raise ValueError(f"Invalid RDP host target: {opts.rdp_host!r}")
            from engine import analyze
            report = Scanner(session.runner).scan(
                opts, progress=lambda done, total, label, _r: session.err(f"[{done:2}/{total}] {label}"),
                checks=checks, stages=stages,
            )
            analysis = analyze(report.results, report.unselected)
            session._report, session._analysis, session._snapshot = report, analysis, report.snapshot
        else:
            report, analysis = session.run_scan(
                preset=args.preset, modules=mods, layers=layers,
                smb_host=args.smb_host, rdp_host=args.rdp_host,
                sweep_target=args.sweep_target, tls_target=args.tls_target, sites=args.site,
                authorize_sweep=args.authorize_sweep,
            )

        session.out(session.format_scan_report(report, analysis, anonymize=anonymize))
        if args.save:
            try:
                saved = session.save_scan_report(args.save, report, analysis, anonymize=anonymize)
                session.err(f"Saved: {saved}")
            except ImportError as exc:
                session.err(f"Could not write {Path(args.save).suffix} report (optional dependency missing: {exc}).")
                return 1
        return 0
    except (ValueError, PermissionError) as exc:
        session.err(f"Error: {exc}")
        return 1
