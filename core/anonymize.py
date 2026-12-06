"""Privacy-safe redaction of reports with consistent placeholders."""
from __future__ import annotations

import ipaddress
import re

# well-known public addresses that reveal nothing about the user
KEEP = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "0.0.0.0", "127.0.0.1", "::1", "::",
        "2606:4700:4700::1111", "2001:4860:4860::8888"}
PUBLIC_NAMES = {"localhost", "workgroup", "www.microsoft.com", "www.google.com",
                "www.msftconnecttest.com", "time.windows.com"}

# a colon may follow a MAC ("AA-BB-...-01: open ports") as long as no further hex pair comes after it
_MAC = re.compile(r"(?<![0-9A-Fa-f-])(?<![0-9A-Fa-f]{2}:)(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"
                  r"(?![0-9A-Fa-f-])(?!:[0-9A-Fa-f])")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%\w+)?(?![\w:])")
_UNC_URL = re.compile(r"(?<=://)[^/\s:;]+")


class Anonymizer:
    def __init__(self, secrets: dict[str, str] | None = None):
        """secrets maps a sensitive string to its category, e.g. {'PC-042': 'HOST'}."""
        self._map: dict[str, str] = {}
        self._counts: dict[str, int] = {}
        self._secrets: list[tuple[str, str]] = []
        for value, kind in (secrets or {}).items():
            self.add_secret(value, kind)

    def add_secret(self, value: str, kind: str) -> None:
        value = (value or "").strip()
        if len(value) < 2 or value.lower() in PUBLIC_NAMES or _IPV4.fullmatch(value):
            return
        self._secrets.append((value, kind))
        self._secrets.sort(key=lambda s: -len(s[0]))

    def _alias(self, kind: str, value: str) -> str:
        key = f"{kind}:{value.lower()}"
        if key not in self._map:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            self._map[key] = f"<{kind}-{self._counts[kind]}>"
        return self._map[key]

    def _ipv4(self, match: re.Match) -> str:
        text = match.group(0)
        try:
            addr = ipaddress.IPv4Address(text)
        except ValueError:
            return text
        if text in KEEP or text.startswith("255.") or text == "169.254.0.0":
            return text
        if addr.is_link_local:
            return self._alias("APIPA-IP", text)   # keep the diagnostic meaning
        return self._alias("PRIVATE-IP" if addr.is_private else "PUBLIC-IP", text)

    def _ipv6(self, match: re.Match) -> str:
        text = match.group(0)
        bare = text.split("%")[0]
        try:
            ipaddress.IPv6Address(bare)
        except ValueError:
            return text
        return text if bare.lower() in KEEP else self._alias("IPV6", bare)

    def text(self, value: str) -> str:
        for secret, kind in self._secrets:
            pattern = r"(?<![A-Za-z0-9])" + re.escape(secret) + r"(?![A-Za-z0-9])"
            value = re.sub(pattern, lambda m, k=kind: self._alias(k, m.group(0)), value,
                           flags=re.IGNORECASE)
        value = _UNC_URL.sub(lambda m: m.group(0) if _IPV4.fullmatch(m.group(0)) or m.group(0).startswith("<")
                             or m.group(0).lower() in PUBLIC_NAMES else self._alias("SERVER", m.group(0)), value)
        value = _MAC.sub(lambda m: self._alias("MAC", m.group(0).replace(":", "-")), value)
        value = _IPV6.sub(self._ipv6, value)
        return _IPV4.sub(self._ipv4, value)

    def apply(self, data):
        """Recursively redact strings, including dictionary keys."""
        if isinstance(data, str):
            return self.text(data)
        if isinstance(data, list):
            return [self.apply(item) for item in data]
        if isinstance(data, dict):
            return {self.apply(k): self.apply(v) for k, v in data.items()}
        return data


def collect_secrets(report) -> dict[str, str]:
    """Names that cannot be recognised by pattern alone."""
    secrets: dict[str, str] = {}

    def add(value, kind):
        if value:
            secrets.setdefault(str(value), kind)

    computer = report.snapshot.computer
    add(computer.get("hostname"), "HOST")
    add(report.system.get("hostname") if report.system.get("hostname") != "Unknown" else "", "HOST")
    user = computer.get("user") or ""
    add(user, "USER")
    add(user.split("\\")[-1], "USER")
    if "\\" in user:
        add(user.split("\\")[0], "DOMAIN")
    domain = computer.get("domain") or ""
    add(domain, "DOMAIN")
    add(domain.split(".")[0], "DOMAIN")
    for profile in report.snapshot.profiles:
        name = profile.get("name") or ""
        if name.lower() not in ("network", "unidentified network"):
            add(name, "NETWORK")
    for item in report.results:
        facts = item.facts
        # engines list names that only they can recognise as private: {value: category}
        for value, kind in (facts.get("sensitive") or {}).items():
            add(value, kind)
        add(facts.get("ssid"), "SSID")
        if item.check_id == "hosts":
            for entry in facts.get("entries", []):
                add(entry.get("name"), "HOSTNAME")
        if item.check_id == "vpn":
            for name in facts.get("active", []):
                add(name, "VPN")
        if item.check_id == "proxy":
            for value in (facts.get("server", ""), facts.get("pac", "")):
                for host in re.findall(r"(?:^|=|//|;)([A-Za-z][\w.-]+)(?=[:/;]|$)", value):
                    if host.lower() not in ("http", "https", "ftp", "socks"):
                        add(host, "SERVER")
        if item.check_id == "ports":
            for outcome in facts.get("outcomes", {}).values():
                add(outcome.get("host"), "SERVER")
    return secrets
