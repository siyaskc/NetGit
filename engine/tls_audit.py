"""TLS certificate and firewall SSL-inspection (DPI) audit. Standard library only."""
from __future__ import annotations

import socket
import ssl
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone

from core.models import CheckResult, Layer, Status
from core.netutil import is_valid_target

DEFAULT_TARGETS = ("www.microsoft.com", "www.google.com", "github.com")
EXPIRY_WARNING_DAYS = 21
MAX_TARGETS = 10
# substrings of certificate issuers used by firewalls, secure web gateways and antivirus
INSPECTORS = {
    "fortinet": "Fortinet", "fortigate": "Fortinet", "zscaler": "Zscaler", "palo alto": "Palo Alto Networks",
    "sophos": "Sophos", "cisco umbrella": "Cisco Umbrella", "netskope": "Netskope", "forcepoint": "Forcepoint",
    "blue coat": "Blue Coat", "bluecoat": "Blue Coat", "check point": "Check Point", "checkpoint": "Check Point",
    "sonicwall": "SonicWall", "watchguard": "WatchGuard", "barracuda": "Barracuda", "mcafee": "McAfee",
    "kaspersky": "Kaspersky", "eset ssl": "ESET", "avast": "Avast", "avg technologies": "AVG",
    "bitdefender": "Bitdefender", "sangfor": "Sangfor", "seqrite": "Seqrite", "quick heal": "Quick Heal",
    "untangle": "Untangle", "pfsense": "pfSense", "squid": "Squid proxy", "mitmproxy": "mitmproxy",
    "fiddler": "Fiddler", "charles proxy": "Charles Proxy",
}
PUBLIC_ISSUERS = (
    "digicert", "google trust services", "microsoft corporation", "let's encrypt", "internet security research",
    "sectigo", "globalsign", "godaddy", "starfield", "amazon", "entrust", "identrust", "buypass", "ssl corp",
    "ssl.com", "asseco", "certum", "unizeto", "comodo", "actalis", "cloudflare", "zerossl", "swisssign",
    "telia", "harica", "hellenic academic", "emudhra", "quovadis", "usertrust", "geotrust", "thawte",
)


# -- minimal certificate reader ------------------------------------------------
@dataclass
class Certificate:
    subject: str
    issuer_cn: str
    issuer_org: str
    not_before: datetime
    not_after: datetime

    @property
    def issuer(self) -> str:
        return " / ".join(v for v in (self.issuer_org, self.issuer_cn) if v) or "unknown issuer"


def _tlv(data: bytes, at: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the DER element at offset."""
    tag, length = data[at], data[at + 1]
    start = at + 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4:
            raise ValueError("unsupported length")
        length = int.from_bytes(data[start:start + count], "big")
        start += count
    if start + length > len(data):
        raise ValueError("truncated certificate")
    return tag, start, start + length


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    found = []
    while start < end:
        element = _tlv(data, start)
        found.append(element)
        start = element[2]
    return found


def _name(data: bytes, element) -> dict:
    values = {}
    for _, start, end in _children(data, element[1], element[2]):
        for _, pair_start, pair_end in _children(data, start, end):
            oid, value = _children(data, pair_start, pair_end)[:2]
            encoding = "utf-16-be" if value[0] == 0x1E else "utf-8"
            values[data[oid[1]:oid[2]]] = data[value[1]:value[2]].decode(encoding, errors="replace")
    return values


def _time(data: bytes, element) -> datetime:
    text = data[element[1]:element[2]].decode("ascii")
    if element[0] == 0x17:                       # UTCTime has a two digit year
        text = ("20" if int(text[:2]) < 50 else "19") + text
    return datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)


def parse_certificate(der: bytes) -> Certificate:
    try:
        outer = _tlv(der, 0)
        body = _children(der, outer[1], outer[2])[0]
        fields = _children(der, body[1], body[2])
        if fields[0][0] == 0xA0:                 # explicit version
            fields = fields[1:]
        _serial, _algorithm, issuer, validity, subject = fields[:5]
        before, after = _children(der, validity[1], validity[2])[:2]
        who, by = _name(der, subject), _name(der, issuer)
        common, organisation = b"\x55\x04\x03", b"\x55\x04\x0a"
        return Certificate(who.get(common) or who.get(organisation, ""), by.get(common, ""),
                           by.get(organisation, ""), _time(der, before), _time(der, after))
    except (IndexError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"certificate could not be parsed: {exc}") from None


def inspector(cert: Certificate) -> str:
    text = f"{cert.issuer_org} {cert.issuer_cn}".lower()
    return next((vendor for key, vendor in INSPECTORS.items() if key in text), "")


def is_public_issuer(cert: Certificate) -> bool:
    return any(key in cert.issuer_org.lower() for key in PUBLIC_ISSUERS)


# -- connection ----------------------------------------------------------------
@dataclass
class Handshake:
    der: bytes = b""
    verify_code: int = 0          # 0 means the chain and host name verified
    error: str = ""
    protocol: str = ""


def _connect(host: str, port: int, context: ssl.SSLContext, timeout: float) -> tuple[bytes, str]:
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as secure:
            return secure.getpeercert(binary_form=True) or b"", secure.version() or ""


def handshake(host: str, port: int = 443, timeout: float = 8, context: ssl.SSLContext | None = None) -> Handshake:
    """Verifies against the operating system's trust store. Raises OSError if the host cannot be reached."""
    verified = context or ssl.create_default_context()
    try:
        der, protocol = _connect(host, port, verified, timeout)
        return Handshake(der, 0, "", protocol)
    except ssl.SSLCertVerificationError as exc:
        code, message = exc.verify_code, exc.verify_message
    except ssl.SSLError as exc:
        return Handshake(error=f"TLS handshake failed: {exc.reason or 'protocol error'}", verify_code=-1)
    # second, unverified connection only to read who signed the rejected certificate
    open_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    open_context.check_hostname = False
    open_context.verify_mode = ssl.CERT_NONE
    try:
        der, protocol = _connect(host, port, open_context, timeout)
    except (OSError, ssl.SSLError):
        der, protocol = b"", ""
    return Handshake(der, code or -1, message, protocol)


def parse_tls_targets(text: str) -> list[tuple[str, int]]:
    found = []
    for item in text.replace(",", " ").split():
        host, _, port = item.partition(":")
        # isascii() first: str.isdigit() accepts characters such as '\u00b2' that int() then rejects
        if not is_valid_target(host) or (port and not (port.isascii() and port.isdigit() and 0 < int(port) < 65536)):
            raise ValueError(f"'{item}' is not a valid host or host:port.")
        found.append((host, int(port or 443)))
    found = list(dict.fromkeys(found))
    if len(found) > MAX_TARGETS:
        raise ValueError(f"Use at most {MAX_TARGETS} targets.")
    return found


# -- findings ------------------------------------------------------------------
def _finding(status, check_id, title, summary, **extra) -> CheckResult:
    return CheckResult(status, summary, check_id=check_id, title=title, layer=Layer.SEC.value, **extra)


def judge(host: str, port: int, shake: Handshake, public_target: bool, now: datetime | None = None) -> CheckResult:
    now = now or datetime.now(timezone.utc)
    check_id, title = f"tls_{host}_{port}", f"Certificate: {host}" + ("" if port == 443 else f":{port}")
    command = f"Test-NetConnection {host} -Port {port}"
    sensitive = {} if public_target else {host: "SERVER"}
    cert = None
    if shake.der:
        try:
            cert = parse_certificate(shake.der)
        except ValueError:
            cert = None
    details, vendor, days = [], "", None
    if cert:
        days = (cert.not_after - now).days
        vendor = inspector(cert)
        details = [f"Issued to: {cert.subject}", f"Issued by: {cert.issuer}",
                   f"Valid: {cert.not_before:%Y-%m-%d} to {cert.not_after:%Y-%m-%d} ({days} days left)"]
        private = not is_public_issuer(cert)
        if private and not public_target:
            sensitive.update({v: "ORG" for v in (cert.issuer_org, cert.issuer_cn, cert.subject) if v})
        elif private and cert.issuer_org and not any(k in cert.issuer_org.lower() for k in INSPECTORS):
            sensitive[cert.issuer_org] = "ORG"       # may be the company's own name
    if shake.protocol:
        details.append(f"Protocol: {shake.protocol}")
    facts = {"intercepted": bool(vendor), "vendor": vendor, "issuer_org": cert.issuer_org if cert else "",
             "public_issuer": bool(cert and is_public_issuer(cert)), "public_target": public_target,
             "verified": shake.verify_code == 0, "days_left": days, "sensitive": sensitive}

    def make(status, summary, advice=""):
        return _finding(status, check_id, title, summary, details=details + ([shake.error] if shake.error else []),
                        recommendation=advice, fix_command=command if status in (Status.FAIL, Status.WARN) else "",
                        facts=facts)

    if shake.verify_code == 10 or (days is not None and days < 0):
        return make(Status.FAIL, "The certificate has expired.",
                    "Renew the certificate on the server, and check this PC's date and time.")
    if shake.verify_code == 9:
        return make(Status.FAIL, "The certificate is not valid yet.", "Check this PC's date and time.")
    if shake.verify_code == 18:
        return make(Status.FAIL, "The server presents a self-signed certificate.",
                    "Install a certificate from a trusted authority. On a public site, treat this as interception.")
    if shake.verify_code in (62, 63, 64):
        return make(Status.FAIL, "The certificate does not match this host name.",
                    "Check the name used, DNS answers and any proxy or captive portal in the path.")
    if shake.verify_code:
        if vendor:
            return make(Status.FAIL, f"{vendor} is inspecting this connection, but its root certificate is not "
                                     "trusted on this PC.",
                        "Deploy the inspection CA certificate to this PC (Group Policy or MDM), or exempt the site.")
        if cert and is_public_issuer(cert) and shake.verify_code in (20, 21):
            return make(Status.WARN, "The chain of a public certificate could not be completed.",
                        "This PC may not have downloaded this root yet, or the server omits an intermediate. "
                        "Open the site in a browser (Windows) or update the ca-certificates package (Linux), "
                        "then rescan.")
        if shake.verify_code < 0:
            return make(Status.FAIL, "A secure connection could not be negotiated.",
                        "Check for a firewall blocking TLS, or a server limited to obsolete protocols.")
        return make(Status.FAIL, "The certificate is signed by an authority this PC does not trust.",
                    "Possible interception. Do not enter passwords on this network until the issuer is identified.")
    if vendor:
        return make(Status.WARN, f"HTTPS is decrypted and re-signed by {vendor} (SSL inspection).",
                    "Confirm this matches company policy. Some applications need an inspection exemption.")
    if cert and public_target and not is_public_issuer(cert):
        return make(Status.WARN, f"A public site is signed by an unfamiliar authority: {cert.issuer}.",
                    "This usually means SSL inspection by a firewall or antivirus. Verify the issuer.")
    if days is not None and days < EXPIRY_WARNING_DAYS:
        return make(Status.WARN, f"The certificate expires in {days} day(s).", "Renew it before it lapses.")
    if cert is None:
        return make(Status.INFO, "Connected, but the certificate details could not be read.")
    if not is_public_issuer(cert):
        return make(Status.INFO, f"Trusted by this PC and issued by a private authority: {cert.issuer}.")
    return make(Status.PASS, f"Valid certificate from {cert.issuer_org}, {days} days left.")


def summarize(results: list[CheckResult]) -> CheckResult:
    """One verdict on whether HTTPS is being intercepted, based on the public test sites."""
    public = [r for r in results if r.facts.get("public_target") and r.status is not Status.SKIP]
    sensitive = {}
    for item in results:
        sensitive.update(item.facts.get("sensitive", {}))

    def make(status, summary, advice="", intercepted=False):
        return _finding(status, "tls_dpi", "SSL/TLS Interception (DPI)", summary, recommendation=advice,
                        facts={"intercepted": intercepted, "sensitive": sensitive})

    vendors = sorted({r.facts["vendor"] for r in results if r.facts.get("vendor")})
    if vendors:
        return make(Status.WARN, f"SSL inspection detected: {', '.join(vendors)}.",
                    "Confirm it is sanctioned and that its root certificate is managed.", True)
    odd = Counter(r.facts["issuer_org"] for r in public
                  if r.facts.get("issuer_org") and not r.facts.get("public_issuer"))
    if odd and odd.most_common(1)[0][1] >= 2:
        return make(Status.WARN, f"Unrelated public sites are all signed by '{odd.most_common(1)[0][0]}': "
                                 "HTTPS is very likely being intercepted.",
                    "Identify the device or software that owns this authority.", True)
    if not public:
        return make(Status.SKIP, "No public test site could be reached, so interception was not assessed.")
    if all(r.status is Status.PASS for r in public) and len(public) >= 2:
        return make(Status.PASS, f"No sign of interception on {len(public)} public test sites.")
    return make(Status.INFO, "No interception product identified, but not every test site checked out cleanly.")


def audit(custom: list[tuple[str, int]] = (), public: tuple[str, ...] = DEFAULT_TARGETS,
          shaker=handshake, progress=lambda text: None) -> list[CheckResult]:
    """Direct connections: a mandatory explicit proxy will show as 'could not connect'."""
    targets = [(host, 443, True) for host in public]
    targets += [(host, port, False) for host, port in custom if (host, port) not in {(h, 443) for h in public}]
    results = []
    for host, port, is_public in targets:
        progress(f"Checking certificate of {host}")
        try:
            results.append(judge(host, port, shaker(host, port), is_public))
        except (OSError, ValueError) as exc:        # ValueError: a name the resolver or IDNA codec refuses
            results.append(_finding(
                Status.SKIP, f"tls_{host}_{port}", f"Certificate: {host}",
                f"Could not connect to {host}:{port} ({getattr(exc, 'strerror', None) or type(exc).__name__}).",
                facts={"public_target": is_public, "sensitive": {} if is_public else {host: "SERVER"}}))
    return [summarize(results), *results]
