"""NetGit AI Assistant.

Mode 1, the offline agent (default): answers from the latest scan, the platform-aware diagnosis rules and a
built-in networking knowledge base. It makes no network connection of any kind.

Mode 2, the optional cloud connector: off until the engineer turns it on, supplies their own API key and
accepts the privacy notice. Every prompt is passed through `core.redact.Redactor` first (IPs, MACs, host
names, tokens and user paths never leave the machine), requests are HTTPS only, and the call runs on a
background thread with a hard deadline. NetGit only displays the answer; it never runs a suggested command.
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import osinfo
from .connectors import ConnectorError
from .models import Status
from .redact import Redactor

PRIVACY_NOTICE = (
    "Cloud AI is optional and off by default. When you press Send, your question and a summary of your latest "
    "scan are sent to the provider you choose, using your own API key. NetGit first replaces IP addresses, MAC "
    "addresses, host names, tokens and user names in file paths with placeholders, but text you type yourself is "
    "only pattern-matched, so do not paste anything confidential. Free-tier plans of some providers (for example "
    "Google's free Gemini tier) may keep submitted content, use it to improve their products, and allow human "
    "review. Check your provider's current terms. NetGit sends nothing in the background and never runs commands "
    "that an answer suggests.")
SYSTEM_PROMPT = (
    "You are the NetGit assistant, an expert in Windows and Linux networking, troubleshooting and basic security "
    "for IT support engineers. The data you receive comes from a read-only diagnostic scan. IP addresses, MAC "
    "addresses, host names, tokens and user names were replaced by placeholders such as <PRIVATE-IP-1>; keep "
    "using the placeholders and never ask for the real values or for any secret. Be concise and practical: state "
    "the most likely cause first, then numbered steps. Prefer read-only diagnostic commands, label any command "
    "that changes the system, and name the operating system each command is for. If the scan does not show "
    "enough to decide, say what to measure next instead of guessing.")

MAX_QUESTION = 2000
MAX_ANSWER = 8000
DEADLINE_S = 45
HISTORY_TURNS = 6
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
PROVIDERS = {
    "gemini": {"label": "Google Gemini (free tier available)", "model": "gemini-2.5-flash", "endpoint": ""},
    "openai": {"label": "OpenAI-compatible (OpenAI, Groq, OpenRouter, local Ollama)",
               "model": "gpt-4o-mini", "endpoint": "https://api.openai.com/v1"},
}
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}$")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


@dataclass
class Answer:
    text: str
    mode: str = "offline"                       # offline | cloud
    sources: list = field(default_factory=list)     # check ids the answer used
    redactions: dict = field(default_factory=dict)  # cloud only: what was masked, by kind


# =============================================================================================
# Scan context
# =============================================================================================
def _clip(text: str, size: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= size else text[:size - 1] + "…"


def scan_summary(report, analysis) -> str:
    """A compact, plain-text digest of the latest scan. Raw values: redact before sending anywhere."""
    if report is None:
        return "No scan has been run yet."
    system = report.system or {}
    platform = report.snapshot.computer.get("os") or system.get("os") or "unknown OS"
    lines = [f"Operating system: {platform}",
             f"Active adapter: {system.get('adapter', 'unknown')}  Local IP: {system.get('local_ip', 'unknown')}"]
    if analysis is not None:
        lines.append(f"Verdict: {analysis.verdict}. {_clip(analysis.summary, 600)}")
        if analysis.primary:
            lines.append("Primary cause: " + _clip(analysis.primary.cause, 300))
            lines += [f"  step {i}: {_clip(s, 200)}" for i, s in enumerate(analysis.primary.steps[:5], 1)]
    lines.append("Checks:")
    for item in report.results:
        lines.append(f"- [{item.status.value}] {item.title}: {_clip(item.summary, 240)}")
        if item.status in (Status.FAIL, Status.WARN):
            lines += [f"    {_clip(d, 200)}" for d in item.details[:4]]
    return "\n".join(lines)


# =============================================================================================
# Mode 1: offline agent
# =============================================================================================
TOPICS = {
    "overview": (r"summary|overview|status|what.?s wrong|what is wrong|health|diagnos|result|explain (the |my )?scan",
                 ()),
    "nextsteps": (r"fix|next step|what (should|do) i do|how (do|can) i (solve|resolve)|repair|resolve", ()),
    "connect": (r"no internet|can.?t connect|cannot connect|offline|not working|no connection|disconnect|"
                r"website.*(not|won.?t)|won.?t load|unreachable",
                ("adapter", "apipa", "ip_config", "gateway", "internet", "dns", "proxy")),
    "slow": (r"slow|lag|latency|jitter|packet loss|drops?|unstable|intermittent|buffering",
             ("gateway", "internet", "wifi", "link_speed", "dns", "mtu")),
    "dns": (r"\bdns\b|nslookup|resolve|name resolution|dig\b", ("dns", "hosts", "dns_integrity")),
    "dhcp": (r"dhcp|apipa|169\.254|lease|ip address", ("apipa", "ip_config", "ip_conflict")),
    "wifi": (r"wi-?fi|wireless|ssid|signal|router|access point|2\.4|5 ?ghz", ("wifi", "link_speed", "mac_random")),
    "cable": (r"cable|ethernet|duplex|port speed|nic|adapter|link", ("adapter", "link_speed", "vlan")),
    "gateway": (r"gateway|router|default route", ("gateway", "tracert", "arp")),
    "firewall": (r"firewall|defender|ufw|iptables|nftables|blocked port|port.*blocked", ("firewall", "ports")),
    "proxy": (r"proxy|pac\b", ("proxy",)),
    "vpn": (r"vpn|tunnel|wireguard|openvpn", ("vpn", "mtu")),
    "clock": (r"clock|time sync|ntp|kerberos|date and time", ("ntp",)),
    "mtu": (r"mtu|fragment", ("mtu",)),
    "conflict": (r"conflict|duplicate (ip|address|mac)|arp", ("ip_conflict", "arp")),
    "services": (r"service|networkmanager|systemd|daemon", ("services",)),
    "reboot": (r"reboot|restart|uptime", ("uptime",)),
    "security": (r"secur|safe|hack|malware|suspicious|spoof|intercept|certificate|tls|ssl|https|attack|breach|"
                 r"mitm|man.in.the.middle|hijack|phish",
                 ("hosts", "dns_integrity", "tls_dpi", "proxy", "firewall", "ports", "vpn")),
    "ipv6": (r"ipv6", ("ipv6",)),
}

CONCEPTS = {
    r"\bapipa\b|169\.254": "APIPA (169.254.x.x) is the address a computer gives itself when it asks for one by "
                           "DHCP and nobody answers. It means the machine is on the wire but cannot reach a DHCP "
                           "server: check the cable or Wi-Fi, the VLAN, the DHCP server and its address pool.",
    r"\bdhcp\b": "DHCP hands out IP address, subnet mask, gateway and DNS servers automatically. The client "
                 "broadcasts a request, the server offers an address from its scope, and the client accepts it "
                 "for a limited lease time.",
    r"\bdns\b": "DNS translates names such as www.example.com into IP addresses. A reliable test is to ping a "
                "public IP address (works) and then a name (fails): that points at DNS rather than the connection.",
    r"\bgateway\b": "The default gateway is the router that carries traffic leaving your subnet. If it is "
                    "unreachable, local devices may still work but nothing beyond the subnet will.",
    r"\bmtu\b": "MTU is the largest packet a link carries without fragmenting, usually 1500 bytes. VPNs and PPPoE "
                "lower it; if large pages or uploads stall but small ones work, suspect MTU and use MSS clamping.",
    r"\barp\b": "ARP maps an IP address to a MAC address on the local network. Two IPs answering from one MAC, or "
                "the gateway's MAC changing, can indicate a conflict, proxy ARP or ARP spoofing.",
    r"\bvlan\b": "A VLAN splits a switch into separate broadcast domains. A port in the wrong VLAN gets the wrong "
                 "addresses or none at all.",
    r"\bnat\b": "NAT lets many private addresses share one public address by rewriting packets at the router. "
                "It is why devices at home use 192.168.x.x or 10.x.x.x addresses.",
    r"subnet|cidr|netmask": "A subnet mask (or /prefix) says which part of an address is the network. With "
                            "192.168.1.20/24, anything from 192.168.1.1 to 192.168.1.254 is local; everything else "
                            "goes through the gateway.",
    r"\bttl\b": "TTL is a hop limit in every IP packet. Each router lowers it by one; at zero the packet is "
                "dropped. Traceroute works by sending packets with a rising TTL.",
    r"jitter": "Jitter is the variation in latency between packets. Low average latency with high jitter makes "
               "calls and video stutter; it usually points at Wi-Fi interference or a congested link.",
    r"packet loss": "Packet loss is the share of packets that never arrive. Any sustained loss on the link to the "
                    "gateway points at the cable, Wi-Fi or switch port; loss only beyond the gateway points at "
                    "the ISP or WAN.",
    r"\bproxy\b": "A proxy relays web traffic. A stale or unreachable proxy in system settings breaks browsing "
                  "while ping still works.",
    r"\btls\b|\bssl\b|certificate": "TLS protects HTTPS. A certificate error means the name, date, issuer or chain "
                                    "did not verify: wrong clock, an inspecting proxy with an untrusted CA, or an "
                                    "interception attempt.",
    r"\bntp\b": "NTP keeps the clock accurate. More than about five minutes of skew breaks Kerberos sign-in and "
                "TLS validation.",
    r"\bfirewall\b": "A host firewall filters traffic on the machine itself. Windows uses Windows Defender "
                     "Firewall; Linux commonly uses ufw, firewalld or nftables. NetGit only reads their state.",
    r"\bipv6\b": "IPv6 is the newer addressing system. A machine with an IPv6 address but no working route can "
                 "stall because applications try it first; fix the router advertisement or ask the network team "
                 "before disabling IPv6.",
    r"\btcp\b|\budp\b": "TCP is connection-oriented and reliable (web, SSH, SMB); UDP is connectionless and fast "
                        "(DNS, VoIP, NTP). A blocked port is usually a firewall rule, not a broken network.",
    r"\bmac\b": "A MAC address identifies a network card on the local segment. A leading byte with the 0x02 bit "
                "set means it was assigned by software (privacy randomisation or a manual override).",
}

COMMANDS = {
    "Windows": [("Show IP configuration", "ipconfig /all", False), ("Ping the gateway", "ping -n 10 <gateway>", False),
                ("Trace the route", "tracert -d 8.8.8.8", False), ("Test DNS", "nslookup www.example.com", False),
                ("Show listening ports", "netstat -ano", False), ("Show ARP table", "arp -a", False),
                ("Release and renew the lease", "ipconfig /release && ipconfig /renew", True),
                ("Flush the DNS cache", "ipconfig /flushdns", True)],
    "Linux": [("Show addresses and routes", "ip -br addr; ip route", False),
              ("Ping the gateway", "ping -c 10 <gateway>", False), ("Trace the route", "traceroute -n 8.8.8.8", False),
              ("Test DNS", "dig www.example.com", False), ("Show listening ports", "ss -tulpn", False),
              ("Show the neighbour table", "ip neigh show", False), ("DNS resolver status", "resolvectl status", False),
              ("Renew the lease", "sudo nmcli device reapply <interface>", True),
              ("Flush the DNS cache", "sudo resolvectl flush-caches", True)],
}
SUGGESTIONS = ("What's wrong with my network?", "Why is my internet slow?", "How do I fix this?",
               "Is anything suspicious on this PC?", "Explain DNS vs raw IP", "Show me useful commands")

QUICK_ACTIONS = {
    "en": [
        {"label": "Diagnose Slow Network", "prompt": "Why is my internet slow?"},
        {"label": "Explain Top Issues", "prompt": "What's wrong with my network?"},
        {"label": "Summarize Topology Devices", "prompt": "Summarize discovered topology devices"},
        {"label": "Prepare IT Support Ticket", "prompt": "Prepare an IT Support ticket summary"},
        {"label": "Endpoint Security Posture", "prompt": "Check endpoint security posture"},
    ],
    "ml": [
        {"label": "വേഗത കുറവ് പരിശോധിക്കുക", "prompt": "Why is my internet slow?"},
        {"label": "പ്രധാന പ്രശ്നങ്ങൾ", "prompt": "What's wrong with my network?"},
        {"label": "ടോപോളജി ഉപകരണങ്ങൾ", "prompt": "Summarize discovered topology devices"},
        {"label": "IT സപ്പോർട്ട് ടിക്കറ്റ്", "prompt": "Prepare an IT Support ticket summary"},
        {"label": "സുരക്ഷാ നില പരിശോധന", "prompt": "Check endpoint security posture"},
    ],
}


class OfflineAgent:
    """Rule-and-knowledge-based answers. Deterministic, local, instant."""

    mode = "offline"

    def __init__(self, platform: str | None = None):
        self.platform = platform or osinfo.SYSTEM

    # -- public ------------------------------------------------------------------------------
    @staticmethod
    def _format_host_context(host_context: dict[str, Any] | None) -> str:
        if not isinstance(host_context, dict):
            return ""
        parts = []
        if host_context.get("hostname"):
            parts.append(f"Host: {host_context['hostname']}")
        if host_context.get("os"):
            parts.append(f"OS: {host_context['os']}")
        if host_context.get("adapter"):
            parts.append(f"Adapter: {host_context['adapter']}")
        if host_context.get("local_ip"):
            parts.append(f"Local IP: {host_context['local_ip']}")
        if host_context.get("gateway"):
            parts.append(f"Gateway: {host_context['gateway']}")
        if host_context.get("dns_servers"):
            parts.append(f"DNS: {', '.join(str(x) for x in host_context['dns_servers'])}")
        if host_context.get("topology_count"):
            parts.append(f"Topology Peers: {host_context['topology_count']}")
        return " | ".join(parts)

    @staticmethod
    def _topology_summary_answer(report, host_context: dict[str, Any] | None, lang: str = "en") -> Answer:
        peers = []
        source = ""
        if isinstance(host_context, dict):
            peers = list(host_context.get("topology_peers") or [])
            source = str(host_context.get("topology_source") or "")
        if not peers and report is not None:
            topo_res = report.get("topology_map")
            if topo_res and isinstance(topo_res.facts, dict):
                peers = list(topo_res.facts.get("neighbors") or [])
                source = str(topo_res.facts.get("discovery_source") or source)
        host_str = (host_context or {}).get("hostname") or "This Device"
        ip_str = (host_context or {}).get("local_ip") or "-"
        gw_str = (host_context or {}).get("gateway") or "-"
        header = (
            f"ടോപോളജി സംഗ്രഹം — ഈ ഉപകരണം: {host_str} ({ip_str}), ഗേറ്റ്‌വേ: {gw_str}"
            if lang == "ml"
            else f"Topology Overview — This Device: {host_str} ({ip_str}), Gateway: {gw_str}"
        )
        lines = [header]
        if source:
            lines.append(f"Discovery method: {source}")
        if peers:
            lines.append(
                f"കണ്ടെത്തിയ ഉപകരണങ്ങൾ ({len(peers)}):"
                if lang == "ml"
                else f"Discovered LAN devices ({len(peers)}):"
            )
            for p in peers[:12]:
                tag = " [THIS DEVICE]" if p.get("is_self") else ""
                name = p.get("hostname") or "Unresolved host"
                vend = f" • {p['vendor']}" if p.get("vendor") else ""
                lines.append(f"  • {name}{tag} — {p.get('ip', '-')} ({p.get('mac', '-')}, {p.get('role', 'LAN peer')}{vend})")
        elif isinstance(host_context, dict) and host_context.get("topology_count"):
            cnt = int(host_context.get("topology_count") or 0)
            lines.append(
                f"കണ്ടെത്തിയ ഉപകരണങ്ങൾ: {cnt} (ടോപോളജി വിഭാഗത്തിൽ വിശദാംശങ്ങൾ കാണാം)."
                if lang == "ml"
                else f"Discovered LAN devices: {cnt} (open Topology to inspect peer hostnames and node links)."
            )
        else:
            lines.append(
                "LAN അയൽ ഉപകരണങ്ങൾ ഇതുവരെ കണ്ടെത്തിയിട്ടില്ല. ടോപോളജി വിഭാഗത്തിൽ Refresh Neighbors അമർത്തുക."
                if lang == "ml"
                else "No LAN peers discovered yet. Open Topology and click Refresh Neighbors or Run Topology Scan."
            )
        return Answer("\n".join(lines), sources=["topology_map"] if report is not None and report.get("topology_map") else [])

    @staticmethod
    def _ticket_summary_answer(report, analysis, host_context: dict[str, Any] | None, platform: str, lang: str = "en") -> Answer:
        ctx = host_context if isinstance(host_context, dict) else {}
        os_label = ctx.get("os") or platform
        adapter = ctx.get("adapter") or "unknown"
        gw = ctx.get("gateway") or "-"
        ep_sum = ctx.get("endpoint_summary") or ""
        peers_cnt = ctx.get("topology_count") or 0

        title = "=== IT സപ്പോർട്ട് ടിക്കറ്റ് സംഗ്രഹം (സ്വകാര്യതാ സുരക്ഷിതം) ===" if lang == "ml" else "=== IT Support Ticket Summary (Redacted) ==="
        lines = [
            title,
            f"Platform / OS   : {os_label}",
            f"Active Adapter  : {adapter}",
            f"Gateway         : <GATEWAY-IP>" if gw not in ("", "-") else "Gateway         : None",
            f"LAN Peers Found : {peers_cnt}",
        ]
        if report is not None and analysis is not None:
            r = Redactor.for_report(report)
            counts = report.counts()
            lines.append(f"Scan Verdict    : {analysis.verdict.upper()} (PASS {counts.get('PASS', 0)}, WARN {counts.get('WARN', 0)}, FAIL {counts.get('FAIL', 0)})")
            lines.append(f"Root Summary    : {r.text(analysis.summary)}")
            bad = [item for item in report.results if item.status in (Status.FAIL, Status.WARN)]
            if bad:
                lines.append("Key Findings:")
                for item in bad[:6]:
                    lines.append(f"  - [{item.status.value}] {item.title}: {r.text(item.summary)}")
            if analysis.steps:
                lines.append("Recommended Actions:")
                for idx, step in enumerate(analysis.steps[:5], 1):
                    lines.append(f"  {idx}. {r.text(step)}")
        else:
            lines.append("Scan Verdict    : Pending (Run Full 360° Scan to populate live check evidence)")
        if ep_sum:
            lines.append(f"Endpoint Audit  : {ep_sum}")
        return Answer("\n".join(lines), sources=[r.check_id for r in report.results if r.status in (Status.FAIL, Status.WARN)] if report else [])

    @staticmethod
    def _endpoint_posture_answer(host_context: dict[str, Any] | None, lang: str = "en") -> Answer:
        ctx = host_context if isinstance(host_context, dict) else {}
        ep_sum = str(ctx.get("endpoint_summary") or "").strip()
        if ep_sum:
            prefix = "എൻഡ്പോയിന്റ് സുരക്ഷാ നില:" if lang == "ml" else "Latest Endpoint Security Posture:"
            return Answer(f"{prefix}\n• {ep_sum}")
        if lang == "ml":
            return Answer(
                "എൻഡ്പോയിന്റ് സുരക്ഷാ പരിശോധന ഇതുവരെ നടത്തിയിട്ടില്ല. സൈഡ്‌ബാറിൽ 'Endpoint Security' തുറന്ന് 'Run in Background' അമർത്തുക (65 Windows ചെക്കുകൾക്കായി 'Restart as Administrator' ഉപയോഗിക്കാം)."
            )
        return Answer(
            "No Endpoint Security audit has run in this session yet.\n"
            "• Standard User mode: Open Endpoint Security and click Run in Background for read-only posture checks.\n"
            "• Full 65-check Audit: Click Restart as Administrator inside Endpoint Security."
        )

    def answer(self, question: str, report=None, analysis=None, host_context: dict[str, Any] | None = None, lang: str = "en") -> Answer:
        lang_code = "ml" if str(lang or "en").strip().lower().startswith("ml") else "en"
        question = " ".join(question.split())[:MAX_QUESTION]
        if not question:
            return Answer(
                "നിങ്ങളുടെ നെറ്റ്‌വർക്ക്, ടോപോളജി, അല്ലെങ്കിൽ സുരക്ഷാ പരിശോധനയെക്കുറിച്ച് ചോദിക്കൂ."
                if lang_code == "ml"
                else "Ask a question about your network, or choose one of the suggestions."
            )
        platform = self._platform(report)
        lowered = question.lower()
        if re.search(r"ticket|helpdesk|it support|jira|servicenow|ടിക്കറ്റ്", lowered):
            return self._ticket_summary_answer(report, analysis, host_context, platform, lang=lang_code)
        if re.search(r"topology|netdiscover|lan map|discovered.*device|ടോപോളജി|ഉപകരണ", lowered):
            return self._topology_summary_answer(report, host_context, lang=lang_code)
        if re.search(r"endpoint.*posture|endpoint security|hardening|എൻഡ്പോയിന്റ്", lowered):
            return self._endpoint_posture_answer(host_context, lang=lang_code)
        if re.search(r"command|cheat ?sheet|how (do|can) i (check|test|see|show)|which command", lowered):
            ans = self._commands(platform)
            if lang_code == "ml":
                ans.text = f"{platform} പരിശോധനയ്ക്കുള്ള സുരക്ഷിത കമാൻഡുകൾ (* മാർക്ക് ചെയ്തവ സിസ്റ്റത്തിൽ മാറ്റം വരുത്തുന്നവയാണ്):\n\n{ans.text}"
            return ans
        ctx_line = self._format_host_context(host_context)
        if report is None and ctx_line and re.search(
            r"\b(my ip|local ip|ip address|hostname|host name|my host|this pc|device|adapter|interface|gateway|which network)\b",
            lowered,
        ):
            lead = (
                f"കണ്ടെത്തിയ ഉപകരണ വിവരങ്ങൾ — {ctx_line}."
                if lang_code == "ml"
                else f"Detected endpoint details — {ctx_line}."
            )
            tail = (
                "പൂർണ്ണ ഡയഗ്നോസ്റ്റിക്സിനായി Dashboard അല്ലെങ്കിൽ Full 360° Scan പ്രവർത്തിപ്പിക്കുക."
                if lang_code == "ml"
                else "Run a scan from the Dashboard or Full 360° Scan so I can analyze full diagnostics too."
            )
            return Answer(f"{lead}\n\n{tail}")
        topics = self._topics(lowered)
        parts, sources = [], []
        for topic in topics[:2]:
            text, used = getattr(self, f"_topic_{topic}" if hasattr(self, f"_topic_{topic}") else "_topic_checks")(
                topic, report, analysis, platform)
            parts.append(text)
            sources += used
        concept = self._concept(lowered)
        if concept and (not topics or topics[0] not in ("overview", "nextsteps")):
            parts.insert(0, concept)
        if not parts:
            fallback = self._fallback(report)
            if lang_code == "ml":
                fallback = f"നെറ്റ്‌വർക്ക് സംശയങ്ങൾ, സ്കാൻ ഫലങ്ങൾ, ടോപോളജി, IT സപ്പോർട്ട് ടിക്കറ്റുകൾ എന്നിവയിൽ എനിക്ക് സഹായിക്കാം.\n\n{fallback}"
            elif report is None and ctx_line:
                fallback = f"Detected endpoint — {ctx_line}.\n\n{fallback}"
            return Answer(fallback)
        if report is None and topics:
            suffix = "Run a scan from the Dashboard so I can answer from your real results."
            if lang_code == "ml":
                suffix = "യഥാർത്ഥ സ്കാൻ ഫലങ്ങൾക്കായി Dashboard-ൽ നിന്ന് Run Scan പ്രവർത്തിപ്പിക്കുക."
            elif ctx_line:
                suffix = f"Current endpoint: {ctx_line}. {suffix}"
            parts.append(suffix)
        if lang_code == "ml" and topics:
            parts.insert(0, f"നെറ്റ്‌വർക്ക് പരിശോധന സംഗ്രഹം ({platform}):")
        return Answer("\n\n".join(parts), sources=list(dict.fromkeys(sources)))

    # -- helpers -----------------------------------------------------------------------------
    def _platform(self, report) -> str:
        if report is not None:
            for item in report.results:
                if item.facts.get("platform"):
                    return item.facts["platform"]
        return self.platform if self.platform in COMMANDS else "Windows"

    @staticmethod
    def _topics(lowered: str) -> list[str]:
        scored = []
        for name, (pattern, _) in TOPICS.items():
            hits = len(re.findall(pattern, lowered))
            if hits:
                scored.append((hits, name))
        order = list(TOPICS)
        scored.sort(key=lambda s: (-s[0], order.index(s[1])))
        return [name for _, name in scored]

    @staticmethod
    def _concept(lowered: str) -> str:
        for pattern, text in CONCEPTS.items():
            if re.search(pattern, lowered):
                return text
        return ""

    @staticmethod
    def _fallback(report) -> str:
        ask = "\n".join(f"  • {s}" for s in SUGGESTIONS)
        note = "" if report else " Run a scan first and I can use your real results."
        return ("I can explain scan results, suggest next steps, and answer questions about DNS, DHCP, Wi-Fi, "
                "gateways, MTU, proxies, VPNs, firewalls, clocks and basic network security." + note
                + "\nTry:\n" + ask)

    @staticmethod
    def _describe(item, with_command: bool = True) -> str:
        line = f"• {item.title} [{item.status.value}]: {item.summary}"
        if item.status in (Status.FAIL, Status.WARN) and item.recommendation:
            line += f"\n  What to do: {item.recommendation}"
        if with_command and item.status in (Status.FAIL, Status.WARN) and item.fix_command:
            line += "\n  Command to run yourself (NetGit never runs it): " + item.fix_command.splitlines()[0]
        return line

    # -- topics ------------------------------------------------------------------------------
    def _topic_overview(self, topic, report, analysis, platform):
        if report is None or analysis is None:
            return "I have no scan to summarise yet.", []
        bad = [r for r in report.results if r.status in (Status.FAIL, Status.WARN)]
        text = analysis.summary
        if bad:
            text += "\n\nFindings:\n" + "\n".join(self._describe(r, False) for r in bad[:8])
        if analysis.unverified:
            text += f"\n\n{len(analysis.unverified)} check(s) could not be measured, so they are not proof of health."
        return text, [r.check_id for r in bad]

    def _topic_nextsteps(self, topic, report, analysis, platform):
        if report is None or analysis is None:
            return "Run a scan first, then ask again and I will list the steps in priority order.", []
        if analysis.verdict in ("healthy", "scoped"):
            return analysis.summary + "\n\nNothing needs fixing from this scan.", []
        steps = "\n".join(f"{i}. {s}" for i, s in enumerate(analysis.steps[:8], 1))
        command = analysis.primary.fix_command.splitlines()[0] if analysis.primary and analysis.primary.fix_command else ""
        text = f"Most likely cause: {analysis.primary.cause}.\n\nSteps, in order:\n{steps}"
        if command:
            text += f"\n\nA command to run yourself (NetGit never runs it): {command}"
        return text, list(analysis.primary.evidence)

    def _topic_checks(self, topic, report, analysis, platform):
        ids = TOPICS[topic][1]
        if report is None:
            return "", []
        items = [r for r in report.results if r.check_id in ids]
        if not items:
            return "", []
        items.sort(key=lambda r: (r.status in (Status.PASS, Status.INFO), ids.index(r.check_id)))
        bad = [r for r in items if r.status in (Status.FAIL, Status.WARN)]
        head = {"slow": "Here is what the scan measured that affects speed:",
                "connect": "Working from the bottom of the network stack upwards, this is what the scan found:",
                "security": "From a security point of view, the scan shows:"}.get(topic, "This is what the scan shows:")
        text = head + "\n" + "\n".join(self._describe(r) for r in items)
        if not bad:
            text += "\n\nNothing in these results looks wrong."
        return text, [r.check_id for r in items]

    def _commands(self, platform: str) -> Answer:
        rows = ["Useful commands for " + platform + " (commands marked * change state, so run them only when "
                "you have decided to):"]
        for label, command, changes in COMMANDS[platform]:
            rows.append(f"  {'*' if changes else ' '} {label}: {command}")
        return Answer("\n".join(rows))


# =============================================================================================
# Mode 2: cloud connector
# =============================================================================================
def validate_ai_key(value: str) -> str:
    """Provider keys use letters, digits, '-' and '_' (AIza..., sk-..., gsk_...); anything else is a typo."""
    value = (value or "").strip()
    if not 8 <= len(value) <= 400 or not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", value):
        raise ConnectorError("That does not look like an API key (no spaces or unusual characters).")
    return value


def valid_model(model: str) -> bool:
    return bool(_MODEL.match(model or "")) and ".." not in model


def validate_endpoint(url: str) -> str:
    """Base URL of an OpenAI-compatible API. HTTPS only, except a local model on loopback."""
    url = (url or "").strip().rstrip("/")
    parts = urlsplit(url)
    local = (parts.hostname or "") in _LOOPBACK
    if (parts.scheme != "https" and not (parts.scheme == "http" and local)) or not parts.hostname:
        raise ConnectorError("The endpoint must be a complete https:// address (http:// only for a local model).")
    if parts.username or parts.password or parts.query or parts.fragment or any(c.isspace() for c in url):
        raise ConnectorError("The endpoint must not contain credentials, a query string or spaces.")
    return url


def build_request(provider: str, model: str, endpoint: str, key: str, prompts: list[tuple[str, str]]):
    """(url, headers, body) for one chat completion. `prompts` is [(role, text)] with role user|assistant."""
    if not valid_model(model):
        raise ConnectorError("The model name contains characters that are not allowed.")
    if provider == "gemini":
        body = {"systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                "contents": [{"role": "model" if role == "assistant" else "user", "parts": [{"text": text}]}
                             for role, text in prompts],
                "generationConfig": {"maxOutputTokens": 1024, "temperature": 0.3}}
        headers = {"x-goog-api-key": key, "Content-Type": "application/json"}   # the key never goes in the URL
        return GEMINI_URL.format(model=model), headers, json.dumps(body).encode()
    if provider == "openai":
        base = validate_endpoint(endpoint)
        body = {"model": model, "max_tokens": 1024, "temperature": 0.3,
                "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                             *({"role": role, "content": text} for role, text in prompts)]}
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        return base + "/chat/completions", headers, json.dumps(body).encode()
    raise ConnectorError("Unknown AI provider.")


def parse_reply(provider: str, body: bytes) -> str:
    try:
        data = json.loads(body)
        if provider == "gemini":
            text = "".join(part.get("text", "") for part in data["candidates"][0]["content"]["parts"])
        else:
            text = data["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise ConnectorError("The AI provider sent a reply NetGit could not read.") from None
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text or "").strip()
    if not text:
        raise ConnectorError("The AI provider returned an empty answer.")
    return text[:MAX_ANSWER]


STATUS_TEXT = {400: "The provider rejected the request (HTTP 400). Check the model name.",
               401: "The provider rejected the API key (HTTP 401).", 403: "The provider rejected the API key "
               "or this model is not allowed for it (HTTP 403).", 404: "The model or endpoint was not found "
               "(HTTP 404). Check the model name and endpoint.", 408: "The provider timed out (HTTP 408).",
               429: "The free-tier quota or rate limit was reached (HTTP 429). Wait and try again."}


def call_with_deadline(function, seconds: float):
    """Run `function` and give up after `seconds`, whatever the socket does."""
    box: dict = {}

    def target():
        try:
            box["value"] = function()
        except BaseException as exc:      # delivered to the caller, never lost in the thread
            box["error"] = exc
    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        raise ConnectorError("The AI provider did not answer in time.")
    if "error" in box:
        raise box["error"]
    return box["value"]


class CloudAssistant:
    """Opt-in connector. Holds one Redactor per conversation so placeholders stay consistent."""

    mode = "cloud"

    def __init__(self, store, http, deadline: float = DEADLINE_S):
        self.store, self.http, self.deadline = store, http, deadline
        self.redactor: Redactor | None = None
        self.history: list[tuple[str, str]] = []
        self.restore_values = True

    # -- state -------------------------------------------------------------------------------
    def not_ready(self) -> str:
        """Why cloud mode cannot be used right now, or ''."""
        if not self.store.setting("ai_cloud"):
            return "Cloud AI is switched off. Turn it on in Cloud AI settings first."
        if not self.store.setting("ai_notice_ack"):
            return "Please read and accept the privacy notice in Cloud AI settings first."
        if not self.store.has("ai_key"):
            return "No API key is saved. Add your own key in Cloud AI settings."
        return ""

    def reset(self) -> None:
        self.redactor, self.history = None, []

    def _redactor(self, report) -> Redactor:
        if self.redactor is None:
            self.redactor = Redactor.for_report(report)
        return self.redactor

    # -- what will be sent -------------------------------------------------------------------
    def prepare(self, question: str, report, analysis) -> str:
        """The exact, redacted user message. Used both to preview and to send."""
        question = " ".join(question.split())[:MAX_QUESTION]
        redactor = self._redactor(report)
        context = redactor.text(scan_summary(report, analysis))
        return f"Latest NetGit scan (redacted):\n{context}\n\nQuestion: {redactor.text(question)}"

    # -- send --------------------------------------------------------------------------------
    def ask(self, question: str, report, analysis) -> Answer:
        reason = self.not_ready()
        if reason:
            raise ConnectorError(reason)
        if not question.strip():
            raise ConnectorError("Type a question first.")
        message = self.prepare(question, report, analysis)
        redactor = self._redactor(report)
        provider = self.store.setting("ai_provider")
        prompts = [*self.history[-2 * HISTORY_TURNS:], ("user", message)]
        url, headers, body = build_request(provider, self.store.setting("ai_model"),
                                           self.store.setting("ai_endpoint"), self.store.secret("ai_key"), prompts)
        try:
            status, reply = call_with_deadline(
                lambda: self.http.request("POST", url, headers, body, timeout=30), self.deadline)
        except ConnectorError:
            raise
        except Exception as exc:
            raise ConnectorError(f"The AI request failed ({type(exc).__name__}).") from None
        if status != 200:
            raise ConnectorError(STATUS_TEXT.get(status, f"The AI provider returned HTTP {status}."))
        text = parse_reply(provider, reply)
        self.history += [("user", message), ("assistant", text)]
        self.history = self.history[-2 * HISTORY_TURNS:]
        shown = redactor.restore(text) if self.restore_values else text
        return Answer(shown, "cloud", [], redactor.counts())


def run_async(function, deliver) -> threading.Thread:
    """Run `function()` on a background thread and call `deliver(kind, value)` with ('ok', result) or
    ('error', message). Exceptions never escape; messages never contain keys."""
    def work():
        try:
            deliver("ok", function())
        except ConnectorError as exc:
            deliver("error", str(exc))
        except Exception as exc:
            deliver("error", f"Unexpected error ({type(exc).__name__}).")
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    return thread
