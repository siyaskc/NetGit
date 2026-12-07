"""Strict redaction for anything that may leave the machine (the optional cloud AI).

It builds on the report anonymizer and goes further: every IP address (public ones too), MAC address, host
name, e-mail address, API token or password-like value, and the user name inside a local path is replaced
by a stable placeholder such as <PRIVATE-IP-1>. Placeholders are consistent within one session, so a model
can still reason about "<PRIVATE-IP-1> cannot reach <PRIVATE-IP-2>", and `restore` puts the real values
back into the answer on this machine only.
"""
from __future__ import annotations

import ipaddress
import re

from .anonymize import Anonymizer, collect_secrets

KEEP = {"127.0.0.1", "0.0.0.0", "::1", "::"}
# names that identify no one: the vendors and test sites NetGit itself talks to
PUBLIC_DOMAINS = ("google.com", "microsoft.com", "windowsupdate.com", "cloudflare.com", "github.com",
                  "msftconnecttest.com", "windows.com", "example.com", "example.org", "localhost")
FILE_SUFFIXES = {"json", "txt", "exe", "py", "log", "conf", "cfg", "ini", "md", "html", "pdf", "csv", "xml",
                 "pcap", "service", "socket", "target", "sh", "bat", "ps1", "msc", "cpl", "dll", "sys", "deb",
                 "rpm", "yml", "yaml", "toml", "key", "pem", "crt", "cer", "bak", "tmp", "lock", "zip", "gz",
                 "so", "d", "iss", "js", "css", "png", "ico", "jpg", "svg"}

_TOKEN_PREFIX = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,})")
_WEBHOOK = re.compile(r"https://(?:hooks\.slack\.com/services|[\w.-]+\.webhook\.office\.com|"
                      r"discord(?:app)?\.com/api/webhooks)/\S+", re.IGNORECASE)
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})")
_ASSIGNED = re.compile(r"(?i)\b((?:api[_-]?key|access[_-]?key|secret|token|password|passwd|pwd|authorization|"
                       r"x-goog-api-key)\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)")
_USERINFO = re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)")
_OPAQUE = re.compile(r"(?<![A-Za-z0-9_+/=-])(?=[A-Za-z0-9_+/=-]*\d)(?=[A-Za-z0-9_+/=-]*[A-Za-z])"
                     r"[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9_+/=-])")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_WIN_USER = re.compile(r"(?i)(\b[A-Z]:[\\/]+Users[\\/]+)([^\\/\s\"'<>|:*?]+)")
_NIX_USER = re.compile(r"(?<![\w.-])(/(?:home|Users)/)([^/\s\"'<>:;,]+)")
_UNC = re.compile(r"(?<![\w\\])\\\\([^\\\s\"'<>|:*?/]+)(?=\\)")
_FQDN = re.compile(r"(?<![\w@.\-/<])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w-])")


class Redactor(Anonymizer):
    def __init__(self, secrets: dict[str, str] | None = None):
        super().__init__(secrets)
        self.originals: dict[str, str] = {}

    @classmethod
    def for_report(cls, report) -> "Redactor":
        return cls(collect_secrets(report) if report is not None else {})

    # -- bookkeeping ------------------------------------------------------------------------------
    def _alias(self, kind: str, value: str) -> str:
        alias = super()._alias(kind, value)
        self.originals.setdefault(alias, value)
        return alias

    def counts(self) -> dict[str, int]:
        """Distinct values masked so far, by kind (for the privacy summary)."""
        return dict(self._counts)

    @property
    def total(self) -> int:
        return sum(self._counts.values())

    def restore(self, text: str) -> str:
        """Put real values back into a model's answer. Only ever shown locally."""
        for alias in sorted(self.originals, key=len, reverse=True):
            text = text.replace(alias, self.originals[alias])
        return text

    # -- addresses: unlike a report, keep nothing but loopback ---------------------------------------
    def _ipv4(self, match: re.Match) -> str:
        text = match.group(0)
        try:
            address = ipaddress.IPv4Address(text)
        except ValueError:
            return text
        if text in KEEP or text.startswith("255."):
            return text
        if address.is_link_local:
            return self._alias("APIPA-IP", text)
        return self._alias("PRIVATE-IP" if address.is_private else "PUBLIC-IP", text)

    def _ipv6(self, match: re.Match) -> str:
        bare = match.group(0).split("%")[0]
        try:
            ipaddress.IPv6Address(bare)
        except ValueError:
            return match.group(0)
        return bare if bare.lower() in KEEP else self._alias("IPV6", bare)

    # -- secrets and local identifiers ----------------------------------------------------------------
    def _secrets_and_paths(self, value: str) -> str:
        sub = lambda kind: (lambda m: self._alias(kind, m.group(0)))          # noqa: E731
        value = _WEBHOOK.sub(sub("WEBHOOK"), value)
        value = _TOKEN_PREFIX.sub(sub("TOKEN"), value)
        value = _BEARER.sub(lambda m: f"{m.group(1)} {self._alias('TOKEN', m.group(2))}", value)
        value = _ASSIGNED.sub(lambda m: m.group(1) + self._alias("TOKEN", m.group(2)), value)
        value = _USERINFO.sub(sub("CREDENTIAL"), value)
        value = _OPAQUE.sub(sub("TOKEN"), value)
        value = _EMAIL.sub(sub("EMAIL"), value)
        value = _WIN_USER.sub(lambda m: m.group(1) + self._alias("USER", m.group(2)), value)
        value = _NIX_USER.sub(lambda m: m.group(1) + self._alias("USER", m.group(2)), value)
        return _UNC.sub(lambda m: "\\\\" + self._alias("SERVER", m.group(1)), value)

    def _name(self, match: re.Match) -> str:
        name = match.group(0)
        lower = name.lower().rstrip(".")
        if lower.rsplit(".", 1)[-1] in FILE_SUFFIXES or any(
                lower == d or lower.endswith("." + d) for d in PUBLIC_DOMAINS):
            return name
        return self._alias("HOSTNAME", name)

    def text(self, value: str) -> str:
        value = self._secrets_and_paths(value)
        value = super().text(value)
        return _FQDN.sub(self._name, value)


class ReportAnonymizer(Redactor):
    """Report exports: the report anonymizer's address rules (well-known public DNS stays readable so the
    report still makes sense) plus the strict scrubbing of tokens, passwords, e-mail addresses, webhook
    URLs and user names inside local paths. Host names are masked by the secrets NetGit collects."""

    _ipv4 = Anonymizer._ipv4
    _ipv6 = Anonymizer._ipv6

    def text(self, value: str) -> str:
        return Anonymizer.text(self, self._secrets_and_paths(value))
