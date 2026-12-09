"""Turns the ticked modules and optional targets into the checks and engines a scan runs."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field

from core import latency, profiles, topology
from core.checks import ALL_CHECKS
from core.models import CheckResult, Layer, ScanOptions, Status
from core.scanner import Cancelled, Stage

from . import builtin_scanner, http_dns_audit, tls_audit


@dataclass
class Targets:
    """Optional text typed by the engineer. Validated before a scan starts."""
    sweep: str = ""            # private subnet(s); blank means this PC's own subnet
    tls: str = ""              # extra host[:port] certificates
    sites: str = ""            # websites whose security headers to read


@dataclass
class Engines:
    """The network functions behind each engine, replaceable by tests."""
    arp: object = None
    probe: object = builtin_scanner.probe_port
    namer: object = builtin_scanner.reverse_name
    shake: object = tls_audit.handshake
    ask: object = http_dns_audit.query
    get: object = http_dns_audit.fetch
    latency_samples: int = latency.SAMPLES
    latency_interval: float = latency.INTERVAL


@dataclass
class Plan:
    modules: tuple
    checks: list = field(default_factory=list)
    stages: list = field(default_factory=list)
    options: ScanOptions = field(default_factory=ScanOptions)

    @property
    def profile(self) -> list[str]:
        return [m.label for m in profiles.ordered(self.modules)]


def _latency_stage(engines: Engines) -> Stage:
    def run(ctx, progress, cancel):
        return latency.measure(ctx.runner, ctx.snapshot.gateway, engines.latency_samples,
                               engines.latency_interval, progress, cancel)
    return Stage("latency", "Live Latency & Jitter", Layer.IP, run)


def _topology_stage() -> Stage:
    def run(ctx, progress, cancel):
        progress("Mapping local gateway, routes, and ARP neighbors", 0.35)
        if cancel.is_set():
            raise Cancelled
        return topology.run_stage(ctx)
    return Stage("topology_map", "Local Topology & Neighbor Map", Layer.IP, run)


def _sweep_stage(engines: Engines, targets: list[str]) -> Stage:
    def run(ctx, progress, cancel: threading.Event):
        snap = ctx.snapshot
        subnet = builtin_scanner.default_target(snap.local_ip, snap.local_subnet)
        wanted = targets or (builtin_scanner.parse_sweep_targets(subnet) if subnet else [])
        if not wanted:
            return [CheckResult(Status.SKIP, "No private subnet was found on the active adapter. "
                                             "Enter one under Targets & options.",
                                check_id="lan_inventory", title="LAN Discovery & Port Sweep",
                                layer=Layer.SEC.value)]
        sweep = builtin_scanner.Sweep(wanted, subnet, arp=engines.arp, probe=engines.probe, namer=engines.namer)
        sweep.cancelled = cancel          # one Cancel button stops everything

        def report(label, done, total):
            share = done / max(total, 1)
            progress(f"{label}: {done}/{total}", share * 0.3 if label.startswith("ARP") else 0.3 + share * 0.7)
        return builtin_scanner.sweep_results(sweep.run(report))
    return Stage("lan_inventory", "LAN Discovery & Port Sweep", Layer.SEC, run)


def _stepper(progress, cancel, steps: int):
    """progress(text) callback for the audit engines; also where Cancel takes effect."""
    count = [0]

    def step(text):
        if cancel.is_set():
            raise Cancelled
        progress(text, count[0] / max(steps, 1))
        count[0] += 1
    return step


def _tls_stage(engines: Engines, custom: list) -> Stage:
    def run(ctx, progress, cancel):
        step = _stepper(progress, cancel, len(tls_audit.DEFAULT_TARGETS) + len(custom))
        return tls_audit.audit(custom, shaker=engines.shake, progress=step)
    return Stage("tls_dpi", "SSL/TLS Certificate & DPI Inspection", Layer.SEC, run)


def _audit_stage(engines: Engines, sites: list) -> Stage:
    def run(ctx, progress, cancel):
        return http_dns_audit.audit(ctx.snapshot.dns_servers, sites, engines.ask, engines.get,
                                    _stepper(progress, cancel, 4 + len(sites)))
    return Stage("dns_integrity", "HTTP/DNS Security Audit", Layer.SEC, run)


def build_plan(modules, targets: Targets | None = None, options: ScanOptions | None = None,
               engines: Engines | None = None) -> Plan:
    """Raises ValueError, with a message for the user, if nothing is ticked or a target is invalid."""
    chosen = tuple(m.key for m in profiles.ordered(modules))
    if not chosen:
        raise ValueError("Tick at least one module to scan.")
    targets, engines = targets or Targets(), engines or Engines()
    wanted = profiles.check_ids(chosen)
    plan = Plan(chosen, [c for c in ALL_CHECKS if c.check_id in wanted], [], options or ScanOptions())
    # text belonging to an unticked module is ignored, so stale input never blocks a scan
    if "latency" in chosen:
        plan.stages.append(_latency_stage(engines))
    if "topology" in chosen:
        plan.stages.append(_topology_stage())
    if "sweep" in chosen:
        sweep = builtin_scanner.parse_sweep_targets(targets.sweep) if targets.sweep.strip() else []
        plan.stages.append(_sweep_stage(engines, sweep))
    if "tls" in chosen:
        custom = tls_audit.parse_tls_targets(targets.tls) if targets.tls.strip() else []
        plan.stages.append(_tls_stage(engines, custom))
    if "audit" in chosen:
        sites = http_dns_audit.parse_sites(targets.sites) if targets.sites.strip() else []
        plan.stages.append(_audit_stage(engines, sites))
    return plan
