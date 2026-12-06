"""Synthesizes all check results into a root-cause summary and action plan."""
from __future__ import annotations

from dataclasses import dataclass, field

from core.models import CheckResult, Status

from .rules import RULES, Diagnosis, Facts, Severity

PREFIX = "NetGit AI Analysis: "
# checks needed before the engine may call a network healthy
ESSENTIAL = ("adapter", "ip_config", "internet", "dns")


@dataclass
class Analysis:
    verdict: str          # healthy | scoped | attention | degraded | critical | inconclusive
    summary: str
    primary: Diagnosis | None = None
    secondary: list[Diagnosis] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)
    unverified: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "summary": self.summary,
                "primary": self.primary.to_dict() if self.primary else None,
                "secondary": [d.to_dict() for d in self.secondary],
                "steps": self.steps, "unverified": self.unverified}


def _observed_chain(f: Facts, skip: set) -> str:
    """Describe only what the evidence shows to be working."""
    parts = []
    if f.get("adapter", "state") == "up" and f.get("adapter", "active"):
        medium = "Wi-Fi" if f.get("adapter", "wireless") else "the wired network"
        parts.append(f"is connected to {medium}")
    if f.status("ip_config") is Status.PASS and "ip_config" not in skip:
        parts.append("has a valid IP configuration")
    if f.get("gateway", "reachable") is True:
        parts.append("reaches the gateway")
    if f.get("internet", "reachable") is True:
        parts.append("reaches the internet by IP address")
    if not parts:
        return ""
    joined = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
    return "Your PC " + joined


def _generic(item: CheckResult) -> Diagnosis:
    """Ensure no failed or warning check is silently ignored."""
    failed = item.status is Status.FAIL
    return Diagnosis(
        f"check_{item.check_id}", Severity.MEDIUM if failed else Severity.LOW, item.title,
        f"the '{item.title}' check reported: {item.summary.rstrip('.')}",
        [item.recommendation or f"Review the '{item.title}' result."],
        [item.check_id], "Medium", item.fix_command)


def analyze(results: list[CheckResult], unselected=()) -> Analysis:
    """`unselected` holds check ids the user left out on purpose, which is not a collection failure."""
    facts = Facts(results)
    unverified = [r.title for r in results if r.status is Status.SKIP]

    found: list[Diagnosis] = []
    explained: set = set()
    for rule in RULES:
        diagnosis = rule(facts)
        if diagnosis is None:
            continue
        # drop findings that an earlier, lower-layer cause already accounts for
        if set(diagnosis.evidence) <= explained:
            continue
        found.append(diagnosis)
        explained |= diagnosis.explains

    covered = {check for d in found for check in d.evidence}
    for item in results:
        if item.status in (Status.FAIL, Status.WARN) and item.check_id not in covered | explained:
            found.append(_generic(item))

    # stable sort keeps causal order among equal severities
    found.sort(key=lambda d: -d.severity)

    if not found:
        left_out = set(unselected)
        broken = [c for c in ESSENTIAL if c not in left_out and facts.status(c) in (None, Status.SKIP)]
        measured = [r for r in results if r.status is not Status.SKIP]
        if broken or not measured:
            return Analysis(
                "inconclusive",
                PREFIX + "I could not collect enough data to judge this network. "
                         + ("Run NetGit as root (sudo) and make sure the iproute2 and iputils-ping packages "
                            "are installed, then scan again." if facts.linux else
                            "Run NetGit on Windows with administrator rights and scan again."),
                unverified=unverified)
        note = f" {len(unverified)} check(s) could not be measured." if unverified else ""
        if left_out.intersection(ESSENTIAL):
            return Analysis(
                "scoped", f"{PREFIX}No problems were found in what you selected. The core connectivity tests "
                          f"were not all part of this scan, so this is not a verdict on the whole network.{note}",
                unverified=unverified)
        if left_out:
            note += " Modules you did not select were not checked."
        chain = _observed_chain(facts, set()) or "Your PC passed the core tests"
        return Analysis("healthy", f"{PREFIX}{chain}, and DNS resolves names. "
                                   f"No problems were detected.{note}", unverified=unverified)

    primary, others = found[0], found[1:]
    chain = _observed_chain(facts, set(primary.evidence))
    if primary.rule_id == "link_down":
        sentence = f"{primary.cause[0].upper()}{primary.cause[1:]}."
    elif chain and primary.severity >= Severity.MEDIUM:
        sentence = f"{chain}, but {primary.cause}."
    elif primary.severity is Severity.LOW:
        sentence = f"No major fault found. Minor observation: {primary.cause}."
    else:
        sentence = f"{primary.cause[0].upper()}{primary.cause[1:]}."
    if primary.confidence != "High":
        sentence += f" (Confidence: {primary.confidence.lower()}.)"
    if others:
        sentence += f" I also noted {len(others)} other item(s) below."

    verdict = {Severity.CRITICAL: "critical", Severity.HIGH: "degraded",
               Severity.MEDIUM: "attention", Severity.LOW: "attention"}[primary.severity]
    steps = list(primary.steps)
    for extra in others:
        if extra.severity >= Severity.MEDIUM:
            steps.append(f"Then address '{extra.title}': {extra.steps[0]}")
    return Analysis(verdict, PREFIX + sentence, primary, others, steps, unverified)
