"""Thread-safe pywebview JavaScript API bridge wired to NetGit's diagnostic backend."""
from __future__ import annotations

import itertools
import json
import os
import queue
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any, Callable

from core import __app_name__, __version__, osinfo
from core.compare import compare_reports, load_report
from core.connectors import (
    DEFAULTS,
    SUPABASE_SQL,
    ConfigStore,
    ConnectorError,
    Http,
    RateLimiter,
    alert_lines,
    check_peers,
    collect_peers,
    is_critical,
    send_webhook,
    supabase_insert,
    supabase_row,
    test_row,
    validate_api_key,
    validate_supabase_key,
    validate_supabase_url,
    webhook_kind,
)
from core.export import build_payload, default_filename, render_text, save_report
from core.models import ScanOptions, Status
from core.netutil import is_valid_target
from core.profiles import BY_KEY, GROUPS, IT_DEFAULT, MODULES, PRESETS, ordered
from core.runner import Runner
from core.scanner import Scanner
from core.snapshot import Snapshot
from core.summary import domain_scores as _domain_scores, metrics as summary_metrics
from core.topology import TopologyData, discover_peers, extract_topology, format_topology_text
from core.updater import (
    Update,
    check_for_update,
    published_checksums,
    verify_file,
)
from core.watch import WatchMonitor
from engine import analyze
from engine.scan_plan import Engines, Targets, build_plan

from .paths import reduced_motion_enabled

STATUS_LABELS = {
    Status.PASS: "PASS",
    Status.WARN: "WARN",
    Status.FAIL: "FAIL",
    Status.INFO: "INFO",
    Status.SKIP: "SKIP",
}

DIALOG_FILTERS = {
    "pdf": ("PDF (*.pdf)",),
    "html": ("HTML (*.html)",),
    "xml": ("XML (*.xml)",),
    "txt": ("Text (*.txt)",),
    "json": ("JSON (*.json)",),
    "csv": ("CSV (*.csv)",),
    "pcap": ("Capture (*.pcap)",),
    "all": ("All files (*.*)",),
}


def describe_masked(counts: dict) -> str:
    """Summarize redacted categories returned by CloudAssistant/Redactor."""
    if not counts:
        return "nothing needed masking"
    names = {
        "PRIVATE-IP": "private IPs", "PUBLIC-IP": "public IPs", "APIPA-IP": "APIPA IPs", "IPV6": "IPv6",
        "MAC": "MAC addresses", "HOST": "host names", "HOSTNAME": "host names", "USER": "user names",
        "TOKEN": "tokens", "EMAIL": "e-mail addresses", "SERVER": "servers", "NETWORK": "network names",
        "SSID": "Wi-Fi names", "DOMAIN": "domains", "CREDENTIAL": "credentials", "WEBHOOK": "webhooks",
    }
    return "masked " + ", ".join(f"{n} {names.get(k, k.lower())}" for k, n in sorted(counts.items()))


def _serialize_result(result) -> dict[str, Any]:
    status_val = result.status.value if hasattr(result.status, "value") else str(result.status)
    return {
        "check_id": result.check_id,
        "title": result.title,
        "layer": result.layer,
        "status": status_val,
        "summary": result.summary,
        "details": list(result.details or ()),
        "recommendation": result.recommendation or "",
        "fix_command": result.fix_command or "",
        "facts": dict(result.facts or {}),
    }


def _serialize_topology(data: TopologyData) -> dict[str, Any]:
    return {
        "hostname": data.hostname,
        "adapter": data.adapter,
        "local_ip": data.local_ip,
        "subnet": data.subnet,
        "gateway": data.gateway,
        "gateway_mac": data.gateway_mac,
        "vlan": data.vlan,
        "dns_servers": list(data.dns_servers),
        "hops": [dict(h) for h in data.hops],
        "neighbors": [
            {
                "ip": n.ip,
                "mac": n.mac,
                "state": n.state,
                "role": n.role,
                "device_kind": getattr(n, "device_kind", "endpoint"),
                "hostname": getattr(n, "hostname", ""),
                "vendor": getattr(n, "vendor", ""),
                "is_self": bool(getattr(n, "is_self", False)),
                "source": getattr(n, "source", ""),
            }
            for n in data.neighbors
        ],
        "routes": [dict(r) for r in data.routes],
        "internet_ok": data.internet_ok,
        "anonymized": data.anonymized,
        "device_info": dict(getattr(data, "device_info", None) or {}),
        "discovery_source": getattr(data, "discovery_source", "neighbor_cache"),
        "self_mac": getattr(data, "self_mac", ""),
        "text": format_topology_text(data),
    }


def _snapshot_payload(snap: Snapshot) -> dict[str, Any]:
    info = snap.header_info()
    adapter = snap.active_adapter or {}
    wifi = adapter.get("wifi") if isinstance(adapter.get("wifi"), dict) else {}
    return {
        **info,
        "gateway": snap.gateway or "",
        "subnet": snap.local_subnet or "",
        "dns_servers": list(snap.dns_servers or []),
        "mtu": adapter.get("mtu") or "",
        "link_speed": adapter.get("link_speed") or "",
        "wifi_signal": wifi.get("signal", "") if wifi else "",
        "wifi_ssid": wifi.get("ssid", "") if wifi else "",
        "is_admin": osinfo.is_admin(),
    }


def _report_bundle(report, analysis, snapshot: Snapshot | None = None) -> dict[str, Any]:
    counts = report.counts()
    domains = _domain_scores(report)
    topo = _serialize_topology(extract_topology(report, snapshot or report.snapshot, anonymize=False))
    mtu_res = report.get("mtu")
    topo["mtu_summary"] = mtu_res.summary if mtu_res else ""
    lat_res = report.get("latency")
    lat_facts = (lat_res.facts or {}) if lat_res else {}
    gw_res = report.get("gateway")
    gw_facts = (gw_res.facts or {}) if gw_res else {}
    inet_res = report.get("internet")
    inet_facts = (inet_res.facts or {}) if inet_res else {}
    samples = []
    if lat_facts.get("rtts"):
        samples = [round(float(x), 1) for x in list(lat_facts["rtts"])[:16] if x is not None]
    elif lat_facts.get("samples"):
        samples = [round(float(x), 1) for x in list(lat_facts["samples"])[:16] if x is not None]
    elif topo.get("hops"):
        samples = [round(float(h["avg_ms"]), 1) for h in topo["hops"] if h.get("avg_ms") is not None]

    return {
        "started": report.started,
        "duration_s": report.duration_s,
        "cancelled": report.cancelled,
        "system": dict(report.system),
        "counts": counts,
        "metrics": summary_metrics(report),
        "profile": list(report.profile),
        "analysis": analysis.to_dict() if analysis else None,
        "results": [_serialize_result(r) for r in report.results],
        "domains": domains,
        "topology": topo,
        "latency": {
            "gateway_ms": gw_facts.get("avg_ms"),
            "gateway_loss": gw_facts.get("loss_pct"),
            "avg_ms": lat_facts.get("avg_ms") or inet_facts.get("avg_ms") or gw_facts.get("avg_ms"),
            "jitter_ms": lat_facts.get("jitter_ms"),
            "samples": samples,
        },
    }


class NetGitBridge:
    """JavaScript API bridge exposed via pywebview and testable headlessly without a browser."""

    def __init__(
        self,
        runner: Runner | None = None,
        store: ConfigStore | None = None,
        http: Http | None = None,
        automation: bool = True,
        engines: Engines | None = None,
        on_event: Callable[[str, dict[str, Any]], None] | None = None,
        nmap_finder=None,
        ws_finder=None,
        ws_lister=None,
        initial_view: str = "dashboard",
    ):
        self._runner = runner or Runner()
        self._store = store or ConfigStore()
        self._http = http or Http()
        self._automation = automation
        self._engines = engines
        self._scanner = Scanner(self._runner)
        self._external_event_cb = on_event
        iv = str(initial_view or "dashboard").strip().lower()
        self._initial_view = iv if iv in osinfo._ALLOWED_VIEWS else "dashboard"

        self._window = None
        self._browser_url = ""
        self._browser_token = ""
        self._browser_event_cb = None
        self._closing = threading.Event()
        self._lock = threading.RLock()
        self._event_queue: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue()
        self._dispatcher_started = False

        # Diagnostic state
        self._snapshot: Snapshot | None = None
        self._fast_context: dict[str, Any] = {}
        self._report = None
        self._analysis = None
        self._scanning = False
        self._scan_started = 0.0
        self._last_export_path: str = ""
        self._last_topo_peers: list[dict[str, Any]] | None = None
        self._last_topo_source: str = ""
        self._language: str = "en"

        # Background / tool state
        self._checking_updates = False
        self._update_info: Update | None = None
        self._init_started = False

        self._watch: WatchMonitor | None = None
        self._watch_targets: list[str] = []
        self._watch_history: list[dict[str, Any]] = []

        self._compare_left: dict | None = None
        self._compare_right: dict | None = None
        self._compare_left_label = ""
        self._compare_right_label = ""

        self._ai_offline = None
        self._ai_cloud = None
        self._ai_restore_values = True
        self._ai_jobs = itertools.count(1)
        self._ai_current_job = 0

        self._nmap_finder = nmap_finder
        self._nmap_path: str | None = None
        self._nmap_job = None
        self._nmap_hosts: list = []

        self._ws_finder = ws_finder
        self._ws_lister = ws_lister
        self._ws_tools = None
        self._ws_interfaces: dict[str, str] = {}
        self._ws_job = None
        self._ws_capture_path: Path | None = None

        self._ep_window = None
        self._ep_job = None
        self._ep_last_progress: dict[str, Any] | None = None
        self._ep_last_outcome: dict[str, Any] | None = None

        self._limiter = RateLimiter(4, 60)
        self._threat_cancel: threading.Event | None = None
        self._busy_sections: set[str] = set()

    # ------------------------------------------------------------------
    # Window & event dispatching
    # ------------------------------------------------------------------
    def attach_window(self, window) -> None:
        self._window = window
        self._ensure_dispatcher()

    def attach_browser(self, base_url: str, token: str, event_cb: Callable[[str, dict[str, Any]], None]) -> None:
        self._browser_url = str(base_url or "")
        self._browser_token = str(token or "")
        self._browser_event_cb = event_cb

    def export_dir(self) -> Path:
        folder = osinfo.config_dir() / "exports"
        folder.mkdir(parents=True, exist_ok=True)
        if not osinfo.IS_WINDOWS:
            try:
                os.chmod(folder, 0o700)
            except OSError:
                pass
        return folder

    def save_uploaded_temp(self, filename: str, raw: bytes) -> dict[str, Any]:
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(str(filename or "upload.bin")).name).strip("._") or "upload.bin"
        up_dir = osinfo.config_dir() / "uploads"
        up_dir.mkdir(parents=True, exist_ok=True)
        if not osinfo.IS_WINDOWS:
            try:
                os.chmod(up_dir, 0o700)
            except OSError:
                pass
        target = up_dir / f"{int(time.time() * 1000)}_{safe_name}"
        target.write_bytes(raw)
        return {"ok": True, "path": str(target), "name": Path(str(filename or safe_name)).name}

    def _ensure_dispatcher(self) -> None:
        with self._lock:
            if self._dispatcher_started:
                return
            self._dispatcher_started = True
            threading.Thread(target=self._dispatch_loop, daemon=True, name="netgit-ui-events").start()

    def _dispatch_loop(self) -> None:
        while not self._closing.is_set():
            item = self._event_queue.get()
            if item is None:
                break
            event_name, payload = item
            if self._closing.is_set():
                continue
            targets = [w for w in (self._window, self._ep_window) if w is not None]
            if not targets:
                continue
            try:
                encoded = json.dumps({"event": event_name, "data": payload}, ensure_ascii=False)
                script = f"window.__netgitEvent && window.__netgitEvent({encoded})"
            except Exception:
                continue
            for win in targets:
                try:
                    win.evaluate_js(script)
                except Exception:
                    pass

    def _emit(self, event_name: str, payload: dict[str, Any]) -> None:
        if self._closing.is_set():
            return
        if self._external_event_cb is not None:
            try:
                self._external_event_cb(event_name, payload)
            except Exception:
                pass
        if self._browser_event_cb is not None:
            try:
                self._browser_event_cb(event_name, payload)
            except Exception:
                pass
        if self._window is not None or self._ep_window is not None:
            self._ensure_dispatcher()
            self._event_queue.put((event_name, payload))

    def shutdown(self) -> None:
        self._closing.set()
        try:
            self._scanner.cancel()
        except Exception:
            pass
        if self._watch is not None:
            try:
                self._watch.stop()
            except Exception:
                pass
            self._watch = None
        if self._nmap_job is not None:
            try:
                self._nmap_job.cancel()
            except Exception:
                pass
        if self._ws_job is not None:
            try:
                self._ws_job.cancel()
            except Exception:
                pass
        if self._ep_job is not None:
            try:
                self._ep_job.cancel()
            except Exception:
                pass
        if self._threat_cancel is not None:
            self._threat_cancel.set()
        self._event_queue.put(None)

    # ------------------------------------------------------------------
    # App initialization & context
    # ------------------------------------------------------------------
    def _connector_summary(self) -> dict[str, Any]:
        url = self._store.setting("supabase_url") or ""
        wh_kind = ""
        if self._store.has("webhook_url"):
            try:
                wh_kind = webhook_kind(self._store.secret("webhook_url"))
            except ConnectorError:
                wh_kind = "webhook"
        return {
            "can_store": self._store.can_store,
            "warning": self._store.warning,
            "has_abuseipdb": self._store.has("abuseipdb_key"),
            "has_virustotal": self._store.has("virustotal_key"),
            "has_webhook": self._store.has("webhook_url"),
            "webhook_kind": wh_kind,
            "supabase_url": url,
            "has_supabase_key": self._store.has("supabase_key"),
            "alert_auto": bool(self._store.setting("alert_auto")),
            "alert_anonymize": bool(self._store.setting("alert_anonymize")),
            "sync_auto": bool(self._store.setting("sync_auto")),
            "sync_anonymize": bool(self._store.setting("sync_anonymize")),
            "supabase_sql": SUPABASE_SQL,
        }

    def _ai_summary(self) -> dict[str, Any]:
        from core import ai_agent as ai
        return {
            "privacy_notice": ai.PRIVACY_NOTICE,
            "providers": ai.PROVIDERS,
            "suggestions": list(ai.SUGGESTIONS),
            "quick_actions": ai.QUICK_ACTIONS,
            "settings": {
                "ai_cloud": bool(self._store.setting("ai_cloud")),
                "ai_notice_ack": bool(self._store.setting("ai_notice_ack")),
                "ai_provider": self._store.setting("ai_provider"),
                "ai_model": self._store.setting("ai_model"),
                "ai_endpoint": self._store.setting("ai_endpoint"),
                "ai_restore": bool(self._ai_restore_values),
                "has_key": self._store.has("ai_key"),
            },
        }

    def get_initial_state(self) -> dict[str, Any]:
        """Fast initial payload for the web UI; heavy probes run on background threads."""
        modules = [
            {
                "key": m.key,
                "group": m.group,
                "label": m.label,
                "checks": len(m.check_ids),
                "has_stage": bool(m.stage),
                "stage": m.stage,
                "default": m.key in IT_DEFAULT,
            }
            for m in MODULES
        ]
        presets = [{"key": k, "label": label, "modules": list(mods)} for k, (label, mods) in PRESETS.items()]
        if self._snapshot is not None:
            snap_data = _snapshot_payload(self._snapshot)
        else:
            snap_data = self._seed_payload()
            with self._lock:
                self._fast_context = dict(snap_data)
        report_data = (
            _report_bundle(self._report, self._analysis, self._snapshot)
            if self._report is not None else None
        )
        state = {
            "app_name": __app_name__,
            "version": __version__,
            "initial_view": self._initial_view,
            "language": self._language,
            "platform": osinfo.SYSTEM,
            "is_admin": osinfo.is_admin(),
            "reduced_motion": reduced_motion_enabled(),
            "groups": list(GROUPS),
            "modules": modules,
            "presets": presets,
            "default_modules": list(IT_DEFAULT),
            "plan_counts": self.count_plan(list(IT_DEFAULT)),
            "snapshot": snap_data,
            "report": report_data,
            "verify_how_to": (
                "Get-FileHash .\\netgit.exe -Algorithm SHA256"
                if osinfo.IS_WINDOWS else
                "sha256sum ./netgit-linux-x86_64"
            ),
            "update_check": bool(self._store.setting("update_check")),
            "update_info": self._serialize_update(self._update_info) if self._update_info else None,
            "connectors": self._connector_summary(),
            "ai": self._ai_summary(),
            "endpoint_info": self.ep_status(),
        }
        if self._automation and not self._init_started:
            self._init_started = True
            self.refresh_context()
            if self._store.setting("update_check"):
                def delayed_update():
                    if not self._closing.wait(1.2):
                        self.check_updates(False)
                threading.Thread(target=delayed_update, daemon=True).start()
        return state

    @staticmethod
    def _seed_payload() -> dict[str, Any]:
        fast = Snapshot.fast_header_info()
        return {
            "hostname": fast.get("hostname", ""),
            "os": fast.get("os", osinfo.SYSTEM),
            "adapter": fast.get("adapter", ""),
            "local_ip": fast.get("local_ip", ""),
            "gateway": fast.get("gateway", ""),
            "subnet": fast.get("subnet", ""),
            "dns_servers": list(fast.get("dns_servers") or []),
            "mtu": fast.get("mtu", ""),
            "link_speed": fast.get("link_speed", ""),
            "wifi_signal": "",
            "is_admin": osinfo.is_admin(),
        }

    def refresh_context(self, reset: bool = False) -> dict[str, Any]:
        """Collect OS/adapter/gateway snapshot on a background thread and emit `context_updated`."""
        if reset:
            seed = self._seed_payload()
            with self._lock:
                self._snapshot = None
                self._last_topo_peers = None
                self._last_topo_source = ""
                self._fast_context = dict(seed)
            self._emit("context_updated", {"snapshot": seed, "reset": True})

        def work():
            snap = Snapshot.collect(self._runner)
            with self._lock:
                self._snapshot = snap
            payload = _snapshot_payload(snap)
            self._emit("context_updated", {"snapshot": payload, "reset": False})

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True, "reset": bool(reset)}

    def refresh_from_start(self) -> dict[str, Any]:
        """Reset cached host/IP discovery state and re-run detection from the beginning."""
        return self.refresh_context(reset=True)

    def collect_context_sync(self) -> dict[str, Any]:
        snap = Snapshot.collect(self._runner)
        with self._lock:
            self._snapshot = snap
        return _snapshot_payload(snap)

    # ------------------------------------------------------------------
    # Full 360° Scan
    # ------------------------------------------------------------------
    @staticmethod
    def _build_plan_from_params(selected: list[str], targets_dict: dict[str, Any] | None):
        td = targets_dict or {}
        targets = Targets(
            sweep=str(td.get("sweep") or ""),
            tls=str(td.get("tls") or ""),
            sites=str(td.get("sites") or ""),
        )
        opts = ScanOptions(
            smb_host=str(td.get("smb_host") or "").strip(),
            rdp_host=str(td.get("rdp_host") or "").strip(),
        )
        return targets, opts

    def _validate_and_build_plan(self, mod_keys: list[str], targets_dict: dict[str, Any] | None, engines=None):
        t_obj, opts = self._build_plan_from_params(mod_keys, targets_dict)
        if opts.smb_host and not is_valid_target(opts.smb_host):
            raise ValueError(f"Check the File server (SMB) host: {opts.smb_host!r} is not a valid IP or hostname.")
        if opts.rdp_host and not is_valid_target(opts.rdp_host):
            raise ValueError(f"Check the Remote desktop (RDP) host: {opts.rdp_host!r} is not a valid IP or hostname.")
        return build_plan(mod_keys, t_obj, opts, engines or self._engines)

    def count_plan(self, selected: list[str], targets: dict[str, Any] | None = None, engines=None) -> dict[str, Any]:
        mods = ordered(selected)
        try:
            plan = self._validate_and_build_plan([m.key for m in mods], targets, engines or self._engines)
            err = ""
            checks = len(plan.checks)
            stages = len(plan.stages)
        except ValueError as exc:
            err = str(exc)
            checks = 0
            stages = 0
        return {
            "modules": len(mods),
            "total_modules": len(MODULES),
            "checks": checks,
            "stages": stages,
            "requires_consent": "sweep" in {m.key for m in mods},
            "selected": [m.key for m in mods],
            "error": err,
        }

    def start_scan(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = params or {}
        selected = list(params.get("modules") or [])
        sweep_authorized = bool(params.get("sweep_authorized", False))
        mods = ordered(selected)
        if not mods:
            return {"ok": False, "error": "Tick at least one module before starting a scan."}
        if any(m.key == "sweep" for m in mods) and not sweep_authorized:
            return {
                "ok": False,
                "error": "Confirm that you are authorized to scan this network (or uncheck Port & LAN Sweep).",
                "needs_consent": True,
            }
        try:
            plan = self._validate_and_build_plan([m.key for m in mods], params.get("targets"), self._engines)
        except ValueError as exc:
            return {"ok": False, "error": str(exc), "open_targets": True}
        with self._lock:
            if self._scanning:
                return {"ok": False, "error": "A scan is already running."}
            self._scanning = True
            self._scan_started = time.monotonic()

        total_est = len(plan.checks) + len(plan.stages)
        counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 0, "SKIP": 0}
        self._emit("scan_started", {"total": total_est, "modules": len(mods)})

        def on_progress(done: int, total: int, label: str, result=None):
            res_dict = None
            if result is not None:
                res_dict = _serialize_result(result)
                counts[res_dict["status"]] = counts.get(res_dict["status"], 0) + 1
            self._emit("scan_progress", {
                "done": done,
                "total": max(total, 1),
                "label": label,
                "counts": dict(counts),
                "elapsed_s": round(time.monotonic() - self._scan_started, 1),
                "result": res_dict,
            })

        def work():
            try:
                report = self._scanner.scan(
                    plan.options, progress=on_progress, checks=plan.checks,
                    stages=plan.stages, profile=plan.profile,
                )
                analysis = analyze(report.results, report.unselected)
                with self._lock:
                    self._report = report
                    self._analysis = analysis
                    self._snapshot = report.snapshot
                    self._scanning = False
                bundle = _report_bundle(report, analysis, report.snapshot)
                self._emit("scan_done", {
                    "report": bundle,
                    "snapshot": _snapshot_payload(report.snapshot),
                })
                if self._automation:
                    self._run_post_scan_connectors(report, analysis)
            except Exception as exc:
                with self._lock:
                    self._scanning = False
                self._emit("scan_error", {"error": str(exc)})

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True, "total": total_est}

    def cancel_scan(self) -> dict[str, Any]:
        with self._lock:
            running = self._scanning
        if running:
            self._scanner.cancel()
            return {"ok": True, "cancelling": True}
        return {"ok": True, "cancelling": False}

    def _run_post_scan_connectors(self, report, analysis) -> None:
        if self._store.setting("alert_auto") and self._store.has("webhook_url") and is_critical(report):
            def send_alert_bg():
                try:
                    url = self._store.secret("webhook_url")
                    title, lines = alert_lines(report, analysis, bool(self._store.setting("alert_anonymize")))
                    service = send_webhook(self._http, url, title, lines)
                    self._emit("connector_status", {
                        "section": "alerts", "ok": True,
                        "message": f"Auto-sent {service} alert for failed checks.",
                    })
                except ConnectorError as exc:
                    self._emit("connector_status", {"section": "alerts", "ok": False, "message": str(exc)})
            threading.Thread(target=send_alert_bg, daemon=True).start()

        if self._store.setting("sync_auto") and self._store.setting("supabase_url") and self._store.has("supabase_key"):
            def sync_bg():
                try:
                    payload = build_payload(report, analysis, bool(self._store.setting("sync_anonymize")))
                    supabase_insert(
                        self._http, self._store.setting("supabase_url"),
                        self._store.secret("supabase_key"), supabase_row(payload),
                    )
                    self._emit("connector_status", {
                        "section": "sync", "ok": True, "message": "Auto-synced scan report to Supabase.",
                    })
                except ConnectorError as exc:
                    self._emit("connector_status", {"section": "sync", "ok": False, "message": str(exc)})
            threading.Thread(target=sync_bg, daemon=True).start()

    # ------------------------------------------------------------------
    # Topology
    # ------------------------------------------------------------------
    def get_topology(
        self,
        anonymize: bool = False,
        refresh_snapshot: bool = False,
        discover: bool | None = None,
    ) -> dict[str, Any]:
        snap = self._snapshot
        if refresh_snapshot or snap is None:
            snap = Snapshot.collect(self._runner)
            with self._lock:
                self._snapshot = snap
        has_report_topo = bool(self._report is not None and self._report.get("topology_map"))
        should_discover = bool(discover) if discover is not None else (
            bool(refresh_snapshot) or (not has_report_topo and self._last_topo_peers is None)
        )
        if should_discover:
            peers, src = discover_peers(self._runner, snap, use_netdiscover=True, resolve_names=True)
            with self._lock:
                self._last_topo_peers = peers
                self._last_topo_source = src
        with self._lock:
            cached_peers = list(self._last_topo_peers) if self._last_topo_peers is not None and not has_report_topo else None
            cached_src = self._last_topo_source if cached_peers is not None else ""
        if refresh_snapshot and has_report_topo:
            # Explicit Refresh Neighbors merges fresh discovery even when an older report exists
            peers, src = discover_peers(self._runner, snap, use_netdiscover=True, resolve_names=True)
            with self._lock:
                self._last_topo_peers = peers
                self._last_topo_source = src
            cached_peers = peers
            cached_src = src

        data = extract_topology(
            self._report,
            snap,
            anonymize=bool(anonymize),
            discovered_peers=cached_peers,
            discovery_source=cached_src,
        )
        payload = _serialize_topology(data)
        mtu_res = self._report.get("mtu") if self._report else None
        payload["mtu_summary"] = mtu_res.summary if mtu_res else ""
        return {"ok": True, "topology": payload}

    # ------------------------------------------------------------------
    # Watch Mode
    # ------------------------------------------------------------------
    def default_watch_targets(self) -> list[str]:
        snap = self._snapshot
        out = []
        if snap and snap.gateway:
            out.append(snap.gateway)
        for t in ("1.1.1.1", "8.8.8.8"):
            if t not in out:
                out.append(t)
        return out

    def start_watch(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = params or {}
        raw_targets = str(params.get("targets") or "").strip()
        targets = [t for t in re.split(r"[\s,]+", raw_targets) if t] or self.default_watch_targets()
        targets = list(dict.fromkeys(targets))
        if len(targets) > 6:
            return {"ok": False, "error": f"Watch up to 6 targets at once ({len(targets)} entered)."}
        interval = float(params.get("interval") or 2.0)
        interval = max(0.5, min(30.0, interval))

        self.stop_watch()
        self._watch_targets = targets
        self._watch_history = []
        holder: dict[str, WatchMonitor | None] = {"mon": None}

        def on_sample(sample, stats):
            mon = holder["mon"]
            if mon is None or mon is not self._watch:
                return
            gw = (self._snapshot.gateway if self._snapshot else "") or ""
            msg = mon.verdict(gw)
            any_lost = any(s.lost for s in mon.stats.values())
            any_high = any((s.recent and s.recent[-1] is not None and s.recent[-1] > 100) for s in mon.stats.values())
            verdict_level = "fail" if any_lost else ("warn" if any_high else "pass")

            lat = sample.latency_ms
            target = sample.target
            if lat is None:
                event_entry = {"level": "fail", "text": f"{target}: request timed out / lost packet (drops={stats.drops})"}
            elif lat > 100:
                event_entry = {"level": "warn", "text": f"{target}: high latency {lat} ms (jitter={stats.jitter_ms} ms)"}
            else:
                event_entry = {"level": "pass", "text": f"{target}: steady {lat} ms (avg={stats.avg_ms} ms, loss={stats.loss_pct}%)"}

            all_stats = [
                {
                    "target": t_name,
                    "sent": st.sent,
                    "loss": st.loss_pct,
                    "drops": st.drops,
                    "avg": st.avg_ms,
                    "jitter": st.jitter_ms,
                    "min": st.min_ms,
                    "max": st.max_ms,
                    "latency": st.recent[-1] if st.recent else None,
                    "recent": list(st.recent),
                }
                for t_name, st in mon.stats.items()
            ]

            link_speed = ""
            if self._snapshot and self._snapshot.active_adapter:
                link_speed = str(self._snapshot.active_adapter.get("link_speed") or "")

            self._emit("watch_sample", {
                "running": True,
                "target": target,
                "stats": all_stats,
                "verdict": msg,
                "verdict_level": verdict_level,
                "event": event_entry,
                "events": list(mon.events),
                "throughput": {
                    "down_mbps": mon.down_mbps,
                    "up_mbps": mon.up_mbps,
                    "peak_down_mbps": round(mon.peak_down_mbps, 2),
                    "link_speed": link_speed,
                    "history": list(mon.speed_history),
                },
            })

        try:
            mon = WatchMonitor(targets, self._runner, interval=interval, on_sample=on_sample, track_throughput=True)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        holder["mon"] = mon
        self._watch = mon
        mon.start()
        return {"ok": True, "targets": list(mon.stats), "interval": interval}

    def stop_watch(self) -> dict[str, Any]:
        mon = self._watch
        self._watch = None
        if mon is not None:
            mon.stop()
        self._emit("watch_stopped", {"running": False})
        return {"ok": True, "running": False}

    # ------------------------------------------------------------------
    # Compare PCs
    # ------------------------------------------------------------------
    def _open_file_dialog(self, kind: str = "json") -> str:
        if self._window is None:
            return ""
        import webview
        types = DIALOG_FILTERS.get(kind, DIALOG_FILTERS["all"])
        picked = self._window.create_file_dialog(
            webview.FileDialog.OPEN, allow_multiple=False, file_types=types
        )
        return str(picked[0]) if picked else ""

    def _save_file_dialog(self, filename: str, kind: str) -> str:
        if self._window is None:
            return ""
        import webview
        types = DIALOG_FILTERS.get(kind, DIALOG_FILTERS["all"])
        picked = self._window.create_file_dialog(
            webview.FileDialog.SAVE, save_filename=filename, file_types=types
        )
        if not picked:
            return ""
        return str(picked[0]) if isinstance(picked, (tuple, list)) else str(picked)

    def _report_summary_card(self, payload: dict, label: str) -> dict[str, Any]:
        sys_info = payload.get("system") or {}
        counts = payload.get("counts") or {}
        by_id = {r["check_id"]: r.get("facts") or {} for r in payload.get("results", [])}
        ip_facts = by_id.get("ip_config", {})
        tls_res = next((r for r in payload.get("results", []) if "tls" in r.get("check_id", "")), {})
        return {
            "label": label,
            "hostname": sys_info.get("hostname") or "Unknown",
            "os": sys_info.get("os") or "Unknown",
            "adapter": sys_info.get("adapter") or "–",
            "local_ip": sys_info.get("local_ip") or "–",
            "dns": ", ".join(map(str, ip_facts.get("dns_servers") or [])) or "–",
            "gateway": ip_facts.get("gateway") or "–",
            "tls": tls_res.get("status", "–"),
            "counts": counts,
            "generated": payload.get("generated", ""),
        }

    def compare_use_current(self, side: str) -> dict[str, Any]:
        if self._report is None:
            return {"ok": False, "error": "Run a Full 360° Scan first to use the current PC."}
        payload = build_payload(self._report, self._analysis, anonymize=False)
        label = f"Current Scan ({payload['system'].get('hostname', 'This PC')})"
        return self._set_compare_side(side, payload, label)

    def compare_load_file(self, side: str, path: str | None = None) -> dict[str, Any]:
        target_path = path or self._open_file_dialog("json")
        if not target_path:
            return {"ok": False, "cancelled": True}
        try:
            payload = load_report(target_path)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        label = Path(target_path).name
        return self._set_compare_side(side, payload, label)

    def _set_compare_side(self, side: str, payload: dict, label: str) -> dict[str, Any]:
        if side == "left":
            self._compare_left, self._compare_left_label = payload, label
        else:
            self._compare_right, self._compare_right_label = payload, label
        return self.compare_compute()

    def compare_compute(self) -> dict[str, Any]:
        left_info = self._report_summary_card(self._compare_left, self._compare_left_label) if self._compare_left else None
        right_info = self._report_summary_card(self._compare_right, self._compare_right_label) if self._compare_right else None
        diffs = []
        message = "Select or load both Baseline and Target reports."
        anon_warn = bool(
            (self._compare_left and self._compare_left.get("anonymized"))
            or (self._compare_right and self._compare_right.get("anonymized"))
        )
        note = (
            "Warning: one or both reports are anonymized — masked placeholders (<PRIVATE-IP-1>, etc.) "
            "cannot be compared reliably between PCs. Export un-anonymized JSON locally to compare."
            if anon_warn else ""
        )
        if self._compare_left and self._compare_right:
            raw_diffs = compare_reports(self._compare_left, self._compare_right)
            diffs = [
                {
                    "check_id": d.check_id,
                    "title": d.title,
                    "item": d.item,
                    "left": d.left,
                    "right": d.right,
                    "important": d.important,
                }
                for d in raw_diffs
            ]
            if diffs:
                message = f"Found {len(diffs)} difference(s) between {self._compare_left_label} and {self._compare_right_label}."
            else:
                message = "0 differences found between these two reports."
        return {
            "ok": True,
            "left": left_info,
            "right": right_info,
            "differences": diffs,
            "message": message,
            "anonymized_warning": anon_warn,
            "note": note,
        }

    # ------------------------------------------------------------------
    # AI Assistant
    # ------------------------------------------------------------------
    def _ensure_ai(self):
        from core import ai_agent as ai
        if self._ai_offline is None:
            self._ai_offline = ai.OfflineAgent(self._runner.platform)
        if self._ai_cloud is None:
            self._ai_cloud = ai.CloudAssistant(self._store, self._http)
        self._ai_cloud.restore_values = bool(self._ai_restore_values)
        return ai

    def ai_check_cloud(self) -> dict[str, Any]:
        self._ensure_ai()
        reason = self._ai_cloud.not_ready()
        return {"ok": not bool(reason), "error": reason or ""}

    def set_language(self, lang: str = "en") -> dict[str, Any]:
        self._language = "ml" if str(lang or "en").strip().lower().startswith("ml") else "en"
        return {"ok": True, "language": self._language}

    def _rich_host_context(self) -> dict[str, Any]:
        with self._lock:
            snap = self._snapshot
            fast_ctx = dict(self._fast_context)
            peers = list(self._last_topo_peers or [])
            topo_src = self._last_topo_source
            ep = dict(self._ep_last_outcome or {}) if self._ep_last_outcome else None
        host_ctx = _snapshot_payload(snap) if snap is not None else (fast_ctx or Snapshot.fast_header_info())
        if not peers and self._report is not None:
            tmap = self._report.get("topology_map")
            if tmap and isinstance(tmap.facts, dict):
                peers = list(tmap.facts.get("neighbors") or [])
                topo_src = str(tmap.facts.get("discovery_source") or topo_src)
        if peers:
            host_ctx["topology_count"] = len(peers)
            host_ctx["topology_peers"] = peers[:15]
            host_ctx["topology_source"] = topo_src
        if ep and ep.get("ok"):
            sc = ep.get("severity_counts") or {}
            host_ctx["endpoint_summary"] = (
                f"GOOD {ep.get('good', 0)}, BAD {ep.get('bad', 0)}, NOT CHECKED {ep.get('not_checked', 0)} "
                f"(Critical {sc.get('critical', 0)}, High {sc.get('high', 0)}, Medium {sc.get('medium', 0)})"
            )
        return host_ctx

    def prepare_it_ticket(self, lang: str | None = None) -> dict[str, Any]:
        self._ensure_ai()
        use_lang = lang or self._language
        ctx = self._rich_host_context()
        ans = self._ai_offline._ticket_summary_answer(
            self._report, self._analysis, ctx, self._runner.platform, lang=("ml" if str(use_lang).lower().startswith("ml") else "en")
        )
        return {"ok": True, "text": ans.text, "sources": list(ans.sources)}

    def ai_ask(self, question: str, mode: str = "offline", lang: str | None = None) -> dict[str, Any]:
        ai = self._ensure_ai()
        q = (question or "").strip()
        use_lang = lang or self._language
        if not q:
            return {"ok": False, "error": "Enter a question first."}

        if mode == "offline":
            host_ctx = self._rich_host_context()
            ans = self._ai_offline.answer(q, self._report, self._analysis, host_context=host_ctx, lang=use_lang)
            return {
                "ok": True,
                "mode": "offline",
                "speaker": "NetGit (offline)",
                "text": ans.text,
                "sources": list(ans.sources),
                "redactions": "",
                "language": use_lang,
            }

        reason = self._ai_cloud.not_ready()
        if reason:
            return {"ok": False, "error": reason, "needs_setup": True}

        job = next(self._ai_jobs)
        self._ai_current_job = job

        def work():
            self._ai_cloud.restore_values = bool(self._ai_restore_values)
            return self._ai_cloud.ask(q, self._report, self._analysis)

        def deliver(kind: str, value):
            if job != self._ai_current_job:
                return
            self._ai_current_job = 0
            if kind == "ok":
                self._emit("ai_answer", {
                    "ok": True,
                    "job": job,
                    "mode": "cloud",
                    "speaker": f"NetGit Cloud ({self._store.setting('ai_provider')})",
                    "text": value.text,
                    "sources": list(value.sources),
                    "redactions": describe_masked(value.redactions),
                })
            else:
                self._emit("ai_answer", {"ok": False, "job": job, "mode": "cloud", "error": str(value)})

        ai.run_async(work, deliver)
        return {"ok": True, "pending": True, "job": job}

    def ai_preview(self, question: str) -> dict[str, Any]:
        ai = self._ensure_ai()
        try:
            text = self._ai_cloud.prepare(question or "What is wrong?", self._report, self._analysis)
            return {"ok": True, "text": text}
        except ConnectorError as exc:
            return {"ok": False, "error": str(exc)}

    def ai_save_settings(self, data: dict[str, Any]) -> dict[str, Any]:
        ai = self._ensure_ai()
        try:
            provider = str(data.get("ai_provider") or self._store.setting("ai_provider"))
            if provider not in ai.PROVIDERS:
                raise ConnectorError("Unknown AI provider.")
            model = str(data.get("ai_model") or ai.PROVIDERS[provider]["model"]).strip()
            if not ai.valid_model(model):
                raise ConnectorError("Invalid model identifier.")
            endpoint = str(data.get("ai_endpoint") or "").strip()
            if provider == "openai" and endpoint:
                endpoint = ai.validate_endpoint(endpoint)
            elif provider == "openai" and not endpoint:
                endpoint = ai.PROVIDERS["openai"]["endpoint"]
            elif provider == "gemini":
                endpoint = ""

            secrets = {}
            new_key = str(data.get("ai_key") or "").strip()
            if new_key:
                secrets["ai_key"] = ai.validate_ai_key(new_key)

            settings = {
                "ai_cloud": bool(data.get("ai_cloud", self._store.setting("ai_cloud"))),
                "ai_notice_ack": bool(data.get("ai_notice_ack", self._store.setting("ai_notice_ack"))),
                "ai_provider": provider,
                "ai_model": model,
                "ai_endpoint": endpoint,
            }
            prev_provider = str(self._store.setting("ai_provider") or "")
            prev_endpoint = str(self._store.setting("ai_endpoint") or "")
            endpoint_changed = (provider != prev_provider) or (provider == "openai" and endpoint != prev_endpoint)
            if endpoint_changed and not new_key and (self._store.has("ai_key") or settings["ai_cloud"]):
                raise ConnectorError("The endpoint changed, so paste that service's key again.")
            if settings["ai_cloud"] and not settings["ai_notice_ack"]:
                raise ConnectorError("Accept the Cloud AI privacy notice before enabling Cloud AI.")
            if settings["ai_cloud"] and not (secrets.get("ai_key") or self._store.has("ai_key")):
                raise ConnectorError("Save an API key before enabling Cloud AI.")

            if "ai_restore" in data:
                self._ai_restore_values = bool(data["ai_restore"])
                self._ai_cloud.restore_values = self._ai_restore_values

            self._store.update(secrets=secrets, settings=settings)
            return {"ok": True, "ai": self._ai_summary(), "message": "Cloud AI settings saved locally."}
        except ConnectorError as exc:
            return {"ok": False, "error": str(exc)}

    def ai_clear_key(self) -> dict[str, Any]:
        try:
            self._store.update(secrets={"ai_key": ""}, settings={"ai_cloud": False})
            self._ensure_ai()
            self._ai_cloud.reset()
            return {"ok": True, "ai": self._ai_summary(), "message": "API key cleared."}
        except ConnectorError as exc:
            return {"ok": False, "error": str(exc)}

    def ai_reset(self) -> dict[str, Any]:
        self._ensure_ai()
        self._ai_cloud.reset()
        return {"ok": True}

    # ------------------------------------------------------------------
    # Nmap Scanner
    # ------------------------------------------------------------------
    def nmap_detect(self) -> dict[str, Any]:
        from engine import nmap_tool as nmap
        finder = self._nmap_finder or nmap.find_nmap
        self._nmap_path = finder()
        profiles = [
            {"key": p.key, "label": p.label, "description": p.description, "intrusive": p.intrusive}
            for p in nmap.PROFILES.values()
        ]
        return {
            "ok": True,
            "installed": bool(self._nmap_path),
            "path": self._nmap_path or "",
            "download_url": nmap.DOWNLOAD_URL,
            "install_command": nmap.INSTALL_COMMAND,
            "profiles": profiles,
            "subnet": self.nmap_default_subnet(),
        }

    def nmap_default_subnet(self) -> str:
        from engine.builtin_scanner import default_target
        snap = self._snapshot
        if snap and snap.local_ip and snap.local_subnet:
            return default_target(snap.local_ip, snap.local_subnet)
        return "192.168.1.0/24"

    def nmap_start(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        from engine import nmap_tool as nmap
        params = params or {}
        if not self._nmap_path:
            self.nmap_detect()
        if not self._nmap_path:
            return {"ok": False, "error": "Nmap is not installed on this PC."}
        if not params.get("authorized"):
            return {"ok": False, "error": "Confirm that you are authorized to scan these targets."}

        profile_key = str(params.get("profile") or "services")
        profile = nmap.PROFILES.get(profile_key) or next(iter(nmap.PROFILES.values()))
        try:
            targets = nmap.parse_targets(str(params.get("target") or ""))
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

        if self._nmap_job is not None:
            return {"ok": False, "error": "An Nmap scan is already running."}

        intrusive = bool(profile.intrusive)
        public = nmap.has_public_target(targets)
        if (intrusive or public) and not params.get("confirmed"):
            notes = []
            if intrusive:
                notes.append("Vulnerability scripts send active probes that can alert or disrupt sensitive services.")
            if public:
                notes.append("One or more targets are public IP addresses outside private network space.")
            notes.append("Confirm you want to proceed with this scan.")
            return {"ok": False, "needs_confirm": True, "warning": "\n\n".join(notes)}

        job = nmap.NmapScan(self._nmap_path, profile, targets)
        self._nmap_job = job
        started = time.monotonic()

        def on_progress(task, pct):
            self._emit("nmap_progress", {
                "task": task, "percent": pct, "elapsed_s": round(time.monotonic() - started, 1),
            })

        def work():
            try:
                outcome = job.run(on_progress=on_progress)
            except Exception as exc:
                outcome = nmap.ScanOutcome([], "", round(time.monotonic() - started, 1), error=str(exc))
            with self._lock:
                self._nmap_job = None
                self._nmap_hosts = list(outcome.hosts)
            needs_admin, admin_hint = self._privilege_hint(f"{outcome.error}\n{outcome.warnings}", "nmap")
            err_msg = outcome.error
            if admin_hint and err_msg and admin_hint not in err_msg:
                err_msg = f"{err_msg}\n{admin_hint}"
            hosts = [
                {
                    "address": h.address,
                    "state": h.state,
                    "hostname": h.hostname,
                    "mac": h.mac,
                    "vendor": h.vendor,
                    "os_guess": h.os_guess,
                    "vulnerable": h.vulnerable,
                    "scripts": [{"id": sid, "output": out} for sid, out in (h.scripts or ())],
                    "ports": [
                        {
                            "number": p.number, "protocol": p.protocol, "state": p.state,
                            "service": p.service, "version": p.version, "vulnerable": p.vulnerable,
                            "scripts": [{"id": sid, "output": out} for sid, out in (p.scripts or ())],
                        }
                        for p in h.ports
                    ],
                }
                for h in outcome.hosts
            ]
            self._emit("nmap_done", {
                "hosts": hosts,
                "summary": nmap.summarize(outcome.hosts) if outcome.hosts else "",
                "command": outcome.command,
                "duration_s": outcome.duration_s,
                "error": err_msg,
                "needs_admin": needs_admin,
                "admin_hint": admin_hint,
                "cancelled": outcome.cancelled,
                "warnings": outcome.warnings,
            })

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True, "profile": profile.label}

    def nmap_stop(self) -> dict[str, Any]:
        job = self._nmap_job
        if job is not None:
            job.cancel()
        return {"ok": True}

    def nmap_copy_csv(self, anonymize: bool = True) -> dict[str, Any]:
        from engine import nmap_tool as nmap
        if not self._nmap_hosts:
            return {"ok": False, "error": "Run an Nmap scan first."}
        return {"ok": True, "csv": nmap.to_csv(self._nmap_hosts, anonymize=bool(anonymize))}

    def nmap_export_csv(self, anonymize: bool = True, path: str | None = None) -> dict[str, Any]:
        from urllib.parse import quote
        from engine import nmap_tool as nmap
        if not self._nmap_hosts:
            return {"ok": False, "error": "Run an Nmap scan first."}
        browser_fallback = self._window is None and bool(self._browser_url) and not path
        target_path = path or (str(self.export_dir() / "nmap-results.csv") if browser_fallback else self._save_file_dialog("nmap-results.csv", "csv"))
        if not target_path:
            return {"ok": False, "cancelled": True}
        csv_text = nmap.to_csv(self._nmap_hosts, anonymize=bool(anonymize))
        out = Path(target_path)
        out.write_text(csv_text, encoding="utf-8")
        res: dict[str, Any] = {"ok": True, "path": str(out)}
        if browser_fallback:
            res["download_url"] = f"/_netgit/download?token={quote(self._browser_token)}&file={quote(out.name)}"
            res["download_name"] = out.name
        return res

    # ------------------------------------------------------------------
    # Wireshark / TShark
    # ------------------------------------------------------------------
    def ws_detect(self) -> dict[str, Any]:
        from engine import wireshark_tool as ws
        finder = self._ws_finder or ws.find_tools
        self._ws_tools = finder()
        return {
            "ok": True,
            "installed": bool(self._ws_tools),
            "gui": bool(self._ws_tools and self._ws_tools.gui),
            "download_url": ws.DOWNLOAD_URL,
            "install_command": ws.INSTALL_COMMAND,
            "filters": [
                {"key": f.key, "label": f.label, "capture": f.capture, "hint": f.hint}
                for f in ws.FILTERS.values()
            ],
            "durations": list(ws.DURATIONS),
        }

    def ws_interfaces(self) -> dict[str, Any]:
        from engine import wireshark_tool as ws
        if not self._ws_tools:
            self.ws_detect()
        if not self._ws_tools:
            return {"ok": False, "error": "Wireshark / tshark is not installed.", "interfaces": []}
        lister = self._ws_lister or ws.list_interfaces
        try:
            items = lister(self._ws_tools)
        except Exception as exc:
            needs_admin, admin_hint = self._privilege_hint(str(exc), "wireshark")
            msg = f"{exc}\n{admin_hint}" if admin_hint else str(exc)
            return {
                "ok": False,
                "error": msg,
                "needs_admin": needs_admin,
                "admin_hint": admin_hint,
                "interfaces": [],
            }
        seen: set[tuple[str, str]] = set()
        deduped = []
        for i in items:
            key = (i.name, i.device)
            if key not in seen:
                seen.add(key)
                deduped.append(i)
        name_counts: dict[str, int] = {}
        for i in deduped:
            name_counts[i.name] = name_counts.get(i.name, 0) + 1

        adapter_hint = ((self._snapshot.active_adapter or {}).get("name") or "") if self._snapshot else ""
        recommended_device = ""
        if adapter_hint:
            hint_low = adapter_hint.lower()
            for i in deduped:
                if hint_low in i.name.lower() or i.name.lower() in hint_low:
                    recommended_device = i.device
                    break
        if not recommended_device and deduped:
            for i in deduped:
                if "loopback" not in i.name.lower() and i.device != "lo":
                    recommended_device = i.device
                    break

        iface_list = []
        self._ws_interfaces = {}
        for i in deduped:
            label = f"{i.name} ({i.device})" if name_counts.get(i.name, 0) > 1 or i.name != i.device else i.name
            if label in self._ws_interfaces:
                label = f"{i.name} ({i.device})"
            self._ws_interfaces[label] = i.device
            iface_list.append({"label": label, "device": i.device, "name": i.name})
        return {
            "ok": True,
            "interfaces": iface_list,
            "recommended_device": recommended_device,
        }

    def ws_start(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        from engine import wireshark_tool as ws
        params = params or {}
        if not self._ws_tools:
            self.ws_detect()
        if not self._ws_tools:
            return {"ok": False, "error": "Wireshark / tshark is not installed."}
        if not params.get("authorized"):
            return {"ok": False, "error": "Confirm that you are authorized to capture traffic on this network."}
        device = str(params.get("device") or "").strip()
        if not device:
            return {"ok": False, "error": "Select a network interface first."}
        filter_key = str(params.get("filter_key") or "all")
        chosen = ws.FILTERS.get(filter_key) or ws.FILTERS["all"]
        seconds = int(params.get("duration") or ws.DURATIONS[0])

        if self._ws_job is not None:
            return {"ok": False, "error": "A capture is already running."}

        path = ws.new_capture_path(filter_key)
        self._ws_capture_path = path
        job = ws.Capture(self._ws_tools, device, chosen, seconds, path)
        self._ws_job = job
        started = time.monotonic()

        def work():
            def ticker():
                while self._ws_job is job and not self._closing.is_set():
                    elapsed = min(seconds, round(time.monotonic() - started, 1))
                    self._emit("ws_tick", {"elapsed_s": elapsed, "duration_s": seconds})
                    if elapsed >= seconds:
                        break
                    time.sleep(0.25)

            threading.Thread(target=ticker, daemon=True).start()
            err = job.run()
            insights = []
            headline_text = ""
            if not err and not job.cancelled and path.is_file():
                try:
                    self._emit("ws_analysing", {"elapsed_s": round(time.monotonic() - started, 1)})
                    packets = ws.decode(self._ws_tools, path)
                    analyzed = ws.analyze_packets(packets, chosen.key)
                    insights = [_serialize_result(r) for r in analyzed]
                    headline_text = ws.headline(analyzed)
                except Exception as exc:
                    err = str(exc)
            with self._lock:
                self._ws_job = None
            needs_admin, admin_hint = self._privilege_hint(err, "wireshark")
            err_msg = f"{err}\n{admin_hint}" if (admin_hint and err and admin_hint not in err) else err
            self._emit("ws_done", {
                "error": err_msg,
                "needs_admin": needs_admin,
                "admin_hint": admin_hint,
                "cancelled": job.cancelled,
                "headline": headline_text,
                "insights": insights,
                "path": str(path) if path.is_file() else "",
            })

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True, "duration": seconds}

    def ws_stop(self) -> dict[str, Any]:
        if self._ws_job is not None:
            self._ws_job.cancel()
        return {"ok": True}

    def ws_save_pcap(self, path: str | None = None) -> dict[str, Any]:
        from urllib.parse import quote
        src = self._ws_capture_path
        if not src or not src.is_file():
            return {"ok": False, "error": "No completed capture file available."}
        browser_fallback = self._window is None and bool(self._browser_url) and not path
        dest = path or (str(self.export_dir() / src.name) if browser_fallback else self._save_file_dialog(src.name, "pcap"))
        if not dest:
            return {"ok": False, "cancelled": True}
        out = Path(dest)
        shutil.copy2(src, out)
        res: dict[str, Any] = {"ok": True, "path": str(out)}
        if browser_fallback:
            res["download_url"] = f"/_netgit/download?token={quote(self._browser_token)}&file={quote(out.name)}"
            res["download_name"] = out.name
        return res

    def ws_open_wireshark(self) -> dict[str, Any]:
        from engine.external import open_unelevated
        src = self._ws_capture_path
        if not src or not src.is_file():
            return {"ok": False, "error": "No capture file to open."}
        if self._ws_tools and self._ws_tools.gui:
            open_unelevated(str(src))
            return {"ok": True}
        return {"ok": False, "error": "Wireshark GUI executable not found."}

    def ws_delete_pcap(self) -> dict[str, Any]:
        src = self._ws_capture_path
        self._ws_capture_path = None
        if src and src.is_file():
            src.unlink(missing_ok=True)
        return {"ok": True}

    # ------------------------------------------------------------------
    # API Connectors
    # ------------------------------------------------------------------
    def connector_save(self, section: str, data: dict[str, Any]) -> dict[str, Any]:
        try:
            secrets = {}
            settings = {}
            if section == "threats":
                ab = str(data.get("abuseipdb_key") or "").strip()
                vt = str(data.get("virustotal_key") or "").strip()
                if not ab and not vt:
                    raise ConnectorError("Type a key first.")
                if ab:
                    secrets["abuseipdb_key"] = validate_api_key(ab)
                if vt:
                    secrets["virustotal_key"] = validate_api_key(vt)
            elif section == "alerts":
                wh = str(data.get("webhook_url") or "").strip()
                if not wh:
                    raise ConnectorError("Paste a webhook URL first.")
                webhook_kind(wh)
                secrets["webhook_url"] = wh
                if "alert_auto" in data:
                    settings["alert_auto"] = bool(data["alert_auto"])
                if "alert_anonymize" in data:
                    settings["alert_anonymize"] = bool(data["alert_anonymize"])
            elif section == "sync":
                url = str(data.get("supabase_url") or "").strip()
                key = str(data.get("supabase_key") or "").strip()
                prev_url = str(self._store.setting("supabase_url") or "")
                if not url:
                    raise ConnectorError("Enter a Supabase project URL first.")
                validated_url = validate_supabase_url(url)
                if not key and validated_url != prev_url and self._store.has("supabase_key"):
                    raise ConnectorError("The project URL changed, so paste that project's key too.")
                if not key and not self._store.has("supabase_key"):
                    raise ConnectorError("Paste your Supabase publishable/anon key as well.")
                settings["supabase_url"] = validated_url
                if key:
                    secrets["supabase_key"] = validate_supabase_key(key)
                if "sync_auto" in data:
                    settings["sync_auto"] = bool(data["sync_auto"])
                if "sync_anonymize" in data:
                    settings["sync_anonymize"] = bool(data["sync_anonymize"])
            else:
                return {"ok": False, "error": "Unknown connector section."}

            self._store.update(secrets=secrets, settings=settings)
            return {"ok": True, "connectors": self._connector_summary(), "message": "Settings saved securely."}
        except ConnectorError as exc:
            return {"ok": False, "error": str(exc)}

    def connector_clear(self, section: str) -> dict[str, Any]:
        try:
            if section == "threats":
                self._store.update(secrets={"abuseipdb_key": "", "virustotal_key": ""})
            elif section == "alerts":
                self._store.update(secrets={"webhook_url": ""}, settings={"alert_auto": False})
            elif section == "sync":
                self._store.update(secrets={"supabase_key": ""}, settings={"supabase_url": "", "sync_auto": False})
            return {"ok": True, "connectors": self._connector_summary(), "message": f"Cleared {section} settings."}
        except ConnectorError as exc:
            return {"ok": False, "error": str(exc)}

    def connector_set_flag(self, name: str, value: bool) -> dict[str, Any]:
        if name not in DEFAULTS:
            return {"ok": False, "error": "Unknown setting."}
        try:
            self._store.update(settings={name: bool(value)})
            return {"ok": True, "connectors": self._connector_summary()}
        except ConnectorError as exc:
            return {"ok": False, "error": str(exc)}

    def connector_preview_peers(self) -> dict[str, Any]:
        if not (self._store.has("abuseipdb_key") or self._store.has("virustotal_key")):
            return {"ok": False, "error": "Save an AbuseIPDB or VirusTotal API key first."}
        peers = collect_peers(self._runner)
        services = []
        if self._store.has("abuseipdb_key"):
            services.append("AbuseIPDB")
        if self._store.has("virustotal_key"):
            services.append("VirusTotal")
        return {
            "ok": True,
            "count": len(peers),
            "services": services,
            "peers": list(peers[:10]),
        }

    def connector_check_peers(self) -> dict[str, Any]:
        if not (self._store.has("abuseipdb_key") or self._store.has("virustotal_key")):
            return {"ok": False, "error": "Save an AbuseIPDB or VirusTotal API key first."}
        if "threats" in self._busy_sections:
            return {"ok": False, "error": "A threat lookup is already running."}
        self._busy_sections.add("threats")
        cancel = threading.Event()
        self._threat_cancel = cancel

        def work():
            try:
                ab = self._store.secret("abuseipdb_key")
                vt = self._store.secret("virustotal_key")
                peers = collect_peers(self._runner)
                if not peers:
                    self._emit("connector_peers_done", {"ok": True, "results": [], "message": "No external connections seen."})
                    return
                results = check_peers(
                    self._http, peers, ab, vt, self._limiter, cancel,
                    progress=lambda msg: self._emit("connector_status", {"section": "threats", "ok": True, "message": msg}),
                )
                self._emit("connector_peers_done", {
                    "ok": True,
                    "results": [_serialize_result(r) for r in results],
                    "message": f"Checked {len(results)} external peer(s).",
                })
            except Exception as exc:
                self._emit("connector_peers_done", {"ok": False, "results": [], "message": str(exc)})
            finally:
                self._busy_sections.discard("threats")

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True}

    def connector_cancel_peers(self) -> dict[str, Any]:
        if self._threat_cancel is not None:
            self._threat_cancel.set()
        return {"ok": True}

    def connector_send_alert(self, kind: str = "test") -> dict[str, Any]:
        if not self._store.has("webhook_url"):
            return {"ok": False, "error": "Save a webhook URL first."}
        if kind == "report" and self._report is None:
            return {"ok": False, "error": "Run a Full 360° Scan before sending a report alert."}

        def work():
            try:
                url = self._store.secret("webhook_url")
                if kind == "test":
                    title = "NetGit test alert"
                    lines = [f"Test message from NetGit v{__version__}."]
                else:
                    title, lines = alert_lines(
                        self._report, self._analysis, bool(self._store.setting("alert_anonymize"))
                    )
                svc = send_webhook(self._http, url, title, lines)
                self._emit("connector_status", {"section": "alerts", "ok": True, "message": f"Sent to {svc}."})
            except ConnectorError as exc:
                self._emit("connector_status", {"section": "alerts", "ok": False, "message": str(exc)})

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True}

    def connector_sync_now(self, kind: str = "test") -> dict[str, Any]:
        url = self._store.setting("supabase_url")
        if not url or not self._store.has("supabase_key"):
            return {"ok": False, "error": "Save your Supabase project URL and publishable/anon key first."}
        if kind == "report" and self._report is None:
            return {"ok": False, "error": "Run a Full 360° Scan first."}

        def work():
            try:
                key = self._store.secret("supabase_key")
                if kind == "test":
                    row = test_row()
                else:
                    payload = build_payload(self._report, self._analysis, bool(self._store.setting("sync_anonymize")))
                    row = supabase_row(payload)
                supabase_insert(self._http, url, key, row)
                msg = "Connection test row accepted by Supabase." if kind == "test" else "Report synced to Supabase."
                self._emit("connector_status", {"section": "sync", "ok": True, "message": msg})
            except ConnectorError as exc:
                self._emit("connector_status", {"section": "sync", "ok": False, "message": str(exc)})

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True}

    # ------------------------------------------------------------------
    # Export & Reports
    # ------------------------------------------------------------------
    def preview_export(self, anonymize: bool = True, include_remediation: bool = True) -> dict[str, Any]:
        if self._report is None:
            return {"ok": True, "has_report": False, "text": "Run a Full 360° Scan to preview and export a report."}
        payload = build_payload(
            self._report,
            self._analysis,
            anonymize=bool(anonymize),
            include_remediation=bool(include_remediation),
        )
        return {
            "ok": True,
            "has_report": True,
            "anonymized": bool(anonymize),
            "include_remediation": bool(include_remediation),
            "text": render_text(payload, include_remediation=bool(include_remediation)),
        }

    def save_export(self, fmt: str, anonymize: bool = True, path: str | None = None, include_remediation: bool = True) -> dict[str, Any]:
        from urllib.parse import quote
        ext = str(fmt or "txt").lower()
        if ext not in ("pdf", "html", "xml", "txt", "json"):
            return {"ok": False, "error": f"Unsupported format: {ext}"}
        if self._report is None:
            return {"ok": False, "error": "Run a Full 360° Scan before exporting."}
        fname = default_filename(ext)
        browser_fallback = self._window is None and bool(self._browser_url) and not path
        dest = path or (str(self.export_dir() / fname) if browser_fallback else self._save_file_dialog(fname, ext))
        if not dest:
            return {"ok": False, "cancelled": True}
        out = save_report(
            dest,
            self._report,
            self._analysis,
            anonymize=bool(anonymize),
            include_remediation=bool(include_remediation),
        )
        self._last_export_path = str(out)
        res: dict[str, Any] = {"ok": True, "path": str(out), "format": ext}
        if browser_fallback:
            res["download_url"] = f"/_netgit/download?token={quote(self._browser_token)}&file={quote(out.name)}"
            res["download_name"] = out.name
        return res

    def open_last_export(self) -> dict[str, Any]:
        from engine.external import open_unelevated
        if not self._last_export_path or not Path(self._last_export_path).is_file():
            return {"ok": False, "error": "No exported file yet."}
        open_unelevated(self._last_export_path)
        return {"ok": True}

    # ------------------------------------------------------------------
    # Updates & SHA-256 Download Verification
    # ------------------------------------------------------------------
    @staticmethod
    def _serialize_update(u: Update | None) -> dict[str, Any] | None:
        if u is None:
            return None
        return {"version": u.version, "url": u.url, "has_checksums": bool(u.checksums)}

    def set_update_check(self, enabled: bool) -> dict[str, Any]:
        try:
            self._store.update(settings={"update_check": bool(enabled)})
            return {"ok": True, "enabled": bool(enabled)}
        except ConnectorError as exc:
            return {"ok": False, "error": str(exc), "enabled": bool(self._store.setting("update_check"))}

    def check_updates(self, manual: bool = False) -> dict[str, Any]:
        if self._checking_updates:
            return {"ok": True, "checking": True}
        self._checking_updates = True

        def work():
            try:
                upd = check_for_update(self._http)
                self._update_info = upd
                self._emit("update_status", {
                    "manual": manual,
                    "ok": True,
                    "update": self._serialize_update(upd),
                    "error": "",
                })
            except ConnectorError as exc:
                self._emit("update_status", {"manual": manual, "ok": False, "update": None, "error": str(exc)})
            except Exception as exc:
                self._emit("update_status", {"manual": manual, "ok": False, "update": None, "error": type(exc).__name__})
            finally:
                self._checking_updates = False

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True, "checking": True}

    def pick_verify_file(self) -> dict[str, Any]:
        path = self._open_file_dialog("all")
        if not path:
            return {"ok": False, "cancelled": True}
        return {"ok": True, "path": path, "name": Path(path).name}

    def verify_download(self, path: str, expected: str = "") -> dict[str, Any]:
        target = str(path or "").strip()
        if not target or not Path(target).is_file():
            return {"ok": False, "error": "Choose an existing downloaded file first."}
        exp = str(expected or "").strip()

        def work():
            try:
                checksums = None
                version = ""
                if not exp:
                    if self._update_info and self._update_info.checksums:
                        checksums = self._update_info.checksums
                        version = self._update_info.version
                    else:
                        self._emit("verify_progress", {"status": "Fetching published SHA-256 checksums from GitHub..."})
                        version, checksums = published_checksums(self._http)
                res = verify_file(target, checksums=checksums, expected=exp, version=version)
                self._emit("verify_done", {
                    "ok": True,
                    "status": res.status,
                    "verified": res.ok,
                    "actual": res.actual,
                    "expected": res.expected,
                    "asset": res.asset,
                    "version": res.version,
                    "message": res.message,
                })
            except Exception as exc:
                self._emit("verify_done", {"ok": False, "error": str(exc)})

        threading.Thread(target=work, daemon=True).start()
        return {"ok": True, "pending": True}

    def open_external(self, url: str) -> dict[str, Any]:
        from engine.external import open_unelevated
        target = str(url or "").strip()
        if not target.startswith(("https://", "http://")):
            return {"ok": False, "error": "Only web URLs may be opened."}
        open_unelevated(target)
        return {"ok": True}

    # ------------------------------------------------------------------
    # Endpoint Security (Background Runner & Dedicated Window)
    # ------------------------------------------------------------------
    def ep_status(self) -> dict[str, Any]:
        from core.endpoint_check import locate_tools
        tools = locate_tools()
        return {
            "ok": True,
            "available": tools.available,
            "platform": osinfo.SYSTEM,
            "is_admin": osinfo.is_admin(),
            "expected_checks": tools.expected_checks,
            "running": self._ep_job is not None,
            "progress": dict(self._ep_last_progress or {}),
            "result": dict(self._ep_last_outcome or {}) if self._ep_last_outcome else None,
            "window_open": self._ep_window is not None,
        }

    def open_endpoint_window(self) -> dict[str, Any]:
        if self._window is None and self._browser_url:
            from urllib.parse import quote
            from .browser_server import open_browser_url
            url = f"{self._browser_url}/endpoint.html?token={quote(self._browser_token)}"
            opened = open_browser_url(url)
            return {"ok": True, "opened": opened, "browser": True, "url": url}
        if self._window is None:
            return {"ok": True, "opened": False, "headless": True}
        win = self._ep_window
        if win is not None:
            try:
                win.restore()
                win.show()
                return {"ok": True, "opened": True, "reused": True}
            except Exception:
                self._ep_window = None
        try:
            from webui.app import create_endpoint_window
            win = create_endpoint_window(self)
            self._ep_window = win

            def on_closed():
                self._ep_window = None

            win.events.closed += on_closed
            return {"ok": True, "opened": True, "reused": False}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    @staticmethod
    def _privilege_hint(text: str, tool: str) -> tuple[bool, str]:
        """Return (needs_admin, helpful_hint) when an unprivileged Nmap or Wireshark run hits permission walls."""
        if osinfo.is_admin() is not False:
            return False, ""
        low = str(text or "").lower()
        needles = (
            "requires root privileges",
            "requires administrator",
            "requires elevation",
            "dnet: failed to open",
            "access is denied",
            "permission denied",
            "you don't have permission",
            "administrators only",
            "npcap",
            "winpcap",
            "privileged",
        )
        if not any(tok in low for tok in needles):
            return False, ""
        if tool == "nmap":
            return True, (
                "Administrator rights are needed for OS detection (-O) or raw packet scans. "
                "TCP Discovery (-sn) and Service Version (-sV -F) run without admin, or click Restart as Administrator."
            )
        return True, (
            "Npcap packet capture appears restricted to Administrators on this PC. "
            "Restart NetGit as Administrator or allow non-admin capture in Npcap setup."
        )

    def _close_after_relaunch(self) -> None:
        self.shutdown()
        for win in (self._ep_window, self._window):
            if win is not None:
                try:
                    win.destroy()
                except Exception:
                    pass

    def relaunch_as_admin(self, target_view: str = "endpoint") -> dict[str, Any]:
        """Prompt UAC on demand to reopen NetGit elevated, only closing current window if UAC succeeds."""
        res = osinfo.relaunch_as_admin(target_view)
        if res.get("ok") and res.get("launched") and (self._window is not None or self._ep_window is not None):
            t = threading.Timer(0.18, self._close_after_relaunch)
            t.daemon = True
            t.start()
        return res

    def ep_start(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        from core.endpoint_check import EndpointJob, locate_tools, run_unprivileged_posture_outcome
        params = params or {}
        if self._ep_job is not None:
            return {"ok": False, "error": "An Endpoint Security scan is already running."}
        tools = locate_tools()
        force_full = bool(params.get("force_full"))
        label = str(params.get("label") or "").strip()

        # When running as a standard user (asInvoker), run the safe read-only posture suite
        # cleanly unless explicitly forced to run the admin-only full suite.
        if osinfo.is_admin() is False and not force_full:
            sentinel = object()
            self._ep_job = sentinel  # type: ignore[assignment]
            self._ep_last_progress = {
                "done": 0,
                "total": 7,
                "percent": 12,
                "current": "Running standard-user read-only Endpoint Posture audit...",
                "line": "Running standard-user read-only Endpoint Posture audit...",
                "elapsed_s": 0.0,
            }
            self._emit("ep_started", {"total": 7, "label": label, "mode": "posture"})

            def work_posture():
                try:
                    with self._lock:
                        snap = self._snapshot
                    outcome = run_unprivileged_posture_outcome(self._runner, snap=snap)
                except Exception as exc:
                    from core.endpoint_check import EndpointOutcome
                    outcome = EndpointOutcome(ok=False, error=str(exc))
                payload = outcome.to_dict()
                with self._lock:
                    self._ep_job = None
                    self._ep_last_outcome = payload
                self._emit("ep_done", payload)

            threading.Thread(target=work_posture, daemon=True, name="netgit-endpoint-posture").start()
            return {"ok": True, "total": 7, "mode": "posture"}

        if not tools.available:
            return {"ok": False, "error": "Endpoint Security scripts are missing from tools/endpoint_check."}
        job = EndpointJob(
            tools=tools,
            label=label,
            on_progress=self._on_ep_progress,
        )
        self._ep_job = job
        self._ep_last_progress = {
            "done": 0,
            "total": tools.expected_checks,
            "percent": 1,
            "current": "Starting Endpoint Security scan in background...",
            "line": "Starting Endpoint Security scan in background...",
            "elapsed_s": 0.0,
        }
        self._emit("ep_started", {"total": tools.expected_checks, "label": job.label})

        def work():
            try:
                outcome = job.run()
            except Exception as exc:
                from core.endpoint_check import EndpointOutcome
                outcome = EndpointOutcome(ok=False, error=str(exc))
            payload = outcome.to_dict()
            with self._lock:
                self._ep_job = None
                self._ep_last_outcome = payload
            self._emit("ep_done", payload)

        threading.Thread(target=work, daemon=True, name="netgit-endpoint-check").start()
        return {"ok": True, "total": tools.expected_checks}

    def ep_cancel(self) -> dict[str, Any]:
        job = self._ep_job
        if job is not None and hasattr(job, "cancel"):
            job.cancel()
        return {"ok": True, "cancelling": job is not None and hasattr(job, "cancel")}

    def _ensure_ep_xml(self) -> tuple[str, str]:
        from core.endpoint_check import render_endpoint_xml, write_endpoint_xml
        with self._lock:
            res = dict(self._ep_last_outcome or {})
        if not res:
            return "", ""
        xml_path = str(res.get("xml_path") or "").strip()
        if xml_path and Path(xml_path).is_file():
            try:
                return xml_path, Path(xml_path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
        xml_text = render_endpoint_xml(res)
        if res.get("report_dir"):
            try:
                written = write_endpoint_xml(res)
                xml_path = str(written)
                with self._lock:
                    if isinstance(self._ep_last_outcome, dict):
                        self._ep_last_outcome["xml_path"] = xml_path
            except OSError:
                pass
        return xml_path, xml_text

    def ep_get_xml(self) -> dict[str, Any]:
        if not self._ep_last_outcome:
            return {"ok": False, "error": "Run an Endpoint Security scan first to generate XML telemetry."}
        xml_path, xml_text = self._ensure_ep_xml()
        return {
            "ok": True,
            "path": xml_path,
            "name": Path(xml_path).name if xml_path else "EndpointReport.xml",
            "xml": xml_text,
        }

    def ep_open_report(self, kind: str = "html") -> dict[str, Any]:
        from urllib.parse import quote
        from engine.external import open_unelevated
        kind = str(kind or "html").lower()
        if kind == "xml":
            self._ensure_ep_xml()
        res = self._ep_last_outcome or {}
        key = {"html": "html_path", "pdf": "pdf_path", "xml": "xml_path", "folder": "report_dir"}.get(kind, "html_path")
        target = str(res.get(key) or "").strip()
        if not target or not Path(target).exists():
            return {"ok": False, "error": f"No {kind.upper()} output available yet."}
        browser_fallback = self._window is None and bool(self._browser_url)
        if browser_fallback and kind != "folder":
            return {
                "ok": True,
                "path": target,
                "download_url": f"/_netgit/download?token={quote(self._browser_token)}&file={quote(Path(target).name)}",
                "download_name": Path(target).name,
            }
        open_unelevated(target)
        return {"ok": True, "path": target}

    def open_xml_file(self, path: str | None = None) -> dict[str, Any]:
        """Open a local XML report safely (rejecting DTD/ENTITY) for in-app structured inspection."""
        import xml.etree.ElementTree as ET
        from core.endpoint_check import parse_xml_preview
        target = str(path or "").strip() or self._open_file_dialog("xml")
        if not target:
            return {"ok": False, "cancelled": True}
        p = Path(target)
        if not p.is_file():
            return {"ok": False, "error": f"XML file not found: {target}"}
        try:
            if p.stat().st_size > 10_000_000:
                return {"ok": False, "error": "XML file exceeds 10 MB safety limit."}
            raw_xml = p.read_text(encoding="utf-8", errors="replace")
            summary = parse_xml_preview(raw_xml)
        except (OSError, ValueError, ET.ParseError) as exc:
            return {"ok": False, "error": str(exc)}
        return {
            "ok": True,
            "path": str(p),
            "name": p.name,
            "xml": raw_xml,
            "summary": summary,
        }
