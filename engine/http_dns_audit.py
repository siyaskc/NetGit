"""DNS resolver integrity, DNS hijacking and HTTP security header audit. Standard library only."""
from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from core.models import CheckResult, Layer, Status
from core.netutil import is_valid_target

# names whose correct answers are fixed and published by their operators
ANCHORS = {"one.one.one.one": {"1.1.1.1", "1.0.0.1"}, "dns.google": {"8.8.8.8", "8.8.4.4"}}
REFERENCE_SERVERS = ("1.1.1.1", "8.8.8.8")
# TEST-NET-1 (RFC 5737): nothing real lives there, so any DNS answer from it is forged
BLACKHOLE = "192.0.2.53"
CONNECT_TEST_URL = "http://www.msftconnecttest.com/connecttest.txt"
CONNECT_TEST_BODY = b"Microsoft Connect Test"
MAX_SITES = 5


# -- a very small DNS client ----------------------------------------------------
@dataclass
class Reply:
    rcode: int
    addresses: list = field(default_factory=list)


def build_query(ident: int, name: str) -> bytes:
    labels = b"".join(bytes([len(part)]) + part for part in name.rstrip(".").encode("idna").split(b"."))
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)


def _skip_name(data: bytes, at: int) -> int:
    while True:
        length = data[at]
        if length & 0xC0 == 0xC0:
            return at + 2
        at += 1 + length
        if not length:
            return at


def parse_reply(data: bytes, ident: int) -> Reply:
    try:
        got, flags, questions, answers = struct.unpack("!HHHH", data[:8])
        if got != ident or not flags & 0x8000:
            raise ValueError("not a reply to this query")
        at = 12
        for _ in range(questions):
            at = _skip_name(data, at) + 4
        found = []
        for _ in range(answers):
            at = _skip_name(data, at)
            kind, _cls, _ttl, size = struct.unpack("!HHIH", data[at:at + 10])
            at += 10
            if kind == 1 and size == 4:
                found.append(socket.inet_ntoa(data[at:at + 4]))
            at += size
        return Reply(flags & 0x000F, found)
    except (IndexError, struct.error, OSError) as exc:
        raise ValueError(f"malformed DNS reply: {exc}") from None


def query(server: str, name: str, timeout: float = 2.0, port: int = 53) -> Reply | None:
    """None if the server did not give a usable answer in time."""
    ident = secrets.randbits(16)
    try:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, port))          # only datagrams from this server are accepted
            sock.send(build_query(ident, name))
            for _ in range(3):
                try:
                    return parse_reply(sock.recv(4096), ident)
                except ValueError:
                    continue
    except OSError:
        return None
    return None


# -- HTTP ----------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url: str, timeout: float = 8) -> tuple[int, dict, bytes]:
    """(status, lower-cased headers, first bytes). Redirects are returned, not followed. Raises OSError."""
    request = urllib.request.Request(url, headers={"User-Agent": "NetGit-Audit"})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read(2048)
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, {k.lower(): v for k, v in exc.headers.items()}, b""
    except (urllib.error.URLError, ValueError) as exc:
        raise OSError(str(getattr(exc, "reason", exc))) from None


def parse_sites(text: str) -> list[str]:
    """Host names (a pasted https:// URL is reduced to its host)."""
    sites = []
    for item in text.replace(",", " ").split():
        host = urlsplit(item).hostname if "://" in item else item.split("/")[0]
        if not host or not is_valid_target(host):
            raise ValueError(f"'{item}' is not a valid website name.")
        sites.append(host)
    if len(sites) > MAX_SITES:
        raise ValueError(f"Use at most {MAX_SITES} websites.")
    return list(dict.fromkeys(sites))


# -- checks --------------------------------------------------------------------
def _finding(status, check_id, title, summary, **extra) -> CheckResult:
    return CheckResult(status, summary, check_id=check_id, title=title, layer=Layer.SEC.value, **extra)


def resolver_integrity(servers: list[str], ask=query) -> CheckResult:
    title = "DNS Resolver Integrity"
    wrong, filtered, details, answered = [], [], [], 0
    for server in servers:
        for name, expected in ANCHORS.items():
            reply = ask(server, name)
            if reply is None:
                details.append(f"{server}: no answer for {name}")
                continue
            answered += 1
            details.append(f"{server}: {name} -> {', '.join(reply.addresses) or f'rcode {reply.rcode}'}")
            if reply.addresses and not set(reply.addresses) <= expected:
                wrong.append(f"{server} returned {', '.join(reply.addresses)} for {name}")
            elif not reply.addresses:
                filtered.append(f"{server} would not resolve {name}")
    facts = {"tampered": bool(wrong)}
    if wrong:
        return _finding(Status.FAIL, "dns_integrity", title, f"DNS answers are being altered: {wrong[0]}.",
                        details=details, facts=facts, fix_command="Get-DnsClientServerAddress -AddressFamily IPv4",
                        recommendation="Check the configured DNS servers, router settings and the PC for DNS-changing "
                                       "malware. Set trusted resolvers.")
    if not answered:
        return _finding(Status.SKIP, "dns_integrity", title, "No configured DNS server answered the test queries.",
                        details=details, facts=facts)
    if filtered:
        return _finding(Status.WARN, "dns_integrity", title, f"Some lookups are filtered: {filtered[0]}.",
                        details=details, facts=facts,
                        recommendation="Expected with content-filtering DNS. Otherwise check the resolver.")
    return _finding(Status.PASS, "dns_integrity", title, "Configured DNS servers return the published answers.",
                    details=details, facts=facts)


def nxdomain_hijack(servers: list[str], ask=query, token=secrets.token_hex) -> CheckResult:
    title = "DNS NXDOMAIN Hijacking"
    name = f"netgit-probe-{token(10)}.com"
    hijacked, honest, details = [], 0, [f"Test name: {name} (should not exist)"]
    for server in servers:
        reply = ask(server, name)
        if reply is None:
            details.append(f"{server}: no answer")
        elif reply.addresses:
            hijacked.append(server)
            details.append(f"{server}: answered {', '.join(reply.addresses)}")
        else:
            honest += 1
            details.append(f"{server}: no such domain (correct)")
    if hijacked:
        return _finding(Status.WARN, "dns_nxdomain", title,
                        f"{', '.join(hijacked)} invents an address for a domain that does not exist.",
                        details=details, facts={"hijacked": True},
                        recommendation="Often an ISP or router 'search assist' or block page. Use a trusted resolver.",
                        fix_command=f"Resolve-DnsName {name}")
    status = Status.PASS if honest else Status.SKIP
    summary = "Unknown domains are correctly refused." if honest else "No DNS server answered the test."
    return _finding(status, "dns_nxdomain", title, summary, details=details, facts={"hijacked": False})


def transparent_dns(ask=query) -> CheckResult:
    title = "Transparent DNS Interception"
    forged = ask(BLACKHOLE, "one.one.one.one")
    if forged is not None:
        return _finding(Status.WARN, "dns_transparent", title,
                        "Something on the path answers DNS sent to an address that cannot reply: port 53 traffic "
                        "is being redirected.", details=[f"{BLACKHOLE} (reserved test address) sent a reply."],
                        facts={"intercepted": True},
                        recommendation="Check the router or firewall for DNS redirection rules; confirm it is "
                                       "intended.", fix_command=f"nslookup one.one.one.one {BLACKHOLE}")
    # silence only means something if DNS can leave this network at all
    if not any(ask(server, "one.one.one.one") for server in REFERENCE_SERVERS):
        return _finding(Status.SKIP, "dns_transparent", title,
                        "Public DNS servers are unreachable (blocked or offline), so redirection cannot be judged.",
                        facts={"intercepted": None})
    return _finding(Status.PASS, "dns_transparent", title, "No redirection of DNS traffic detected.",
                    facts={"intercepted": False})


def http_tampering(get=fetch) -> CheckResult:
    title = "Plain HTTP Integrity"
    try:
        status, headers, body = get(CONNECT_TEST_URL)
    except OSError as exc:
        return _finding(Status.SKIP, "http_integrity", title, f"The test page could not be fetched ({exc}).")
    if status == 200 and body.strip() == CONNECT_TEST_BODY:
        return _finding(Status.PASS, "http_integrity", title, "Plain HTTP content arrived unmodified.")
    where = headers.get("location", "")
    return _finding(Status.WARN, "http_integrity", title,
                    "Plain HTTP is being redirected or rewritten (captive portal, proxy or injection).",
                    details=[f"Status {status}" + (f", redirected to {where}" if where else "")],
                    recommendation="Complete any Wi-Fi sign-in page. On a corporate network, check the web filter.",
                    fix_command=f"curl.exe -i {CONNECT_TEST_URL}",
                    facts={"sensitive": {urlsplit(where).hostname: "SERVER"} if urlsplit(where).hostname else {}})


HEADERS = (
    ("strict-transport-security", "HTTP Strict Transport Security", True),
    ("content-security-policy", "Content Security Policy", False),
    ("x-content-type-options", "X-Content-Type-Options", False),
    ("x-frame-options", "Clickjacking protection", False),
    ("referrer-policy", "Referrer-Policy", False),
)


def security_headers(site: str, get=fetch) -> CheckResult:
    """Audits a website the engineer names. This describes the server, not this PC."""
    title, check_id = f"Web Security Headers: {site}", f"headers_{site}"
    sensitive = {site: "SERVER"}
    url = f"https://{site}/"
    try:
        for _ in range(4):
            status, headers, _ = get(url)
            target = urljoin(url, headers.get("location", ""))
            if status not in (301, 302, 303, 307, 308) or not target.startswith("https://"):
                break
            url = target
    except OSError as exc:
        return _finding(Status.SKIP, check_id, title, f"The site could not be fetched ({exc}).",
                        facts={"sensitive": sensitive})
    host = urlsplit(url).hostname or site
    sensitive[host] = "SERVER"
    present = dict(headers)
    if "frame-ancestors" in present.get("content-security-policy", ""):
        present.setdefault("x-frame-options", "set by CSP frame-ancestors")
    details = [f"Final address: {url} (HTTP {status})"]
    missing = []
    for key, label, important in HEADERS:
        if key in present:
            details.append(f"Present: {label}: {present[key][:120]}")
        else:
            details.append(f"Missing: {label}")
            missing.append((label, important))
    redirects = None
    try:
        status, headers, _ = get(f"http://{site}/")
        redirects = status in (301, 302, 303, 307, 308) and headers.get("location", "").startswith("https://")
        details.append("HTTP redirects to HTTPS." if redirects else f"HTTP does not redirect to HTTPS ({status}).")
    except OSError:
        details.append("Port 80 did not answer.")
    facts = {"missing": [m for m, _ in missing], "sensitive": sensitive}
    serious = [label for label, important in missing if important]
    if redirects is False:
        serious.append("HTTP to HTTPS redirect")
    if serious:
        return _finding(Status.WARN, check_id, title, f"Missing important protection: {', '.join(serious)}.",
                        details=details, facts=facts, fix_command=f"curl.exe -I https://{site}/",
                        recommendation="Ask the site owner to enforce HTTPS and send an HSTS header.")
    if missing:
        return _finding(Status.INFO, check_id, title, f"{len(missing)} optional security header(s) not set.",
                        details=details, facts=facts)
    return _finding(Status.PASS, check_id, title, "HTTPS is enforced and the common security headers are set.",
                    details=details, facts=facts)


def usable_servers(servers: list[str]) -> list[str]:
    found = []
    for server in servers:
        try:
            address = ipaddress.ip_address(str(server).split("%")[0])
        except ValueError:
            continue
        # fec0::/10 are the placeholder resolvers Windows lists on adapters without IPv6 DNS
        if not (address.version == 6 and address.is_site_local):
            found.append(str(address))
    return list(dict.fromkeys(found))[:4]


def audit(dns_servers: list[str], sites: list[str] = (), ask=query, get=fetch,
          progress=lambda text: None) -> list[CheckResult]:
    servers = usable_servers(dns_servers)
    steps = [("Checking DNS answers", lambda: resolver_integrity(servers, ask)),
             ("Testing unknown domains", lambda: nxdomain_hijack(servers, ask)),
             ("Testing for DNS redirection", lambda: transparent_dns(ask)),
             ("Testing plain HTTP", lambda: http_tampering(get))]
    steps += [(f"Reading headers of {site}", lambda s=site: security_headers(s, get)) for site in sites]
    results = []
    for text, step in steps:
        progress(text)
        results.append(step())
    return results
