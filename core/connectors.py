"""Optional integrations: threat intelligence, chat alerts and cloud sync.

Nothing here runs unless the engineer configures it. Keys are stored encrypted:
Windows DPAPI (current user) on Windows, a private 0600 store on Linux whose master key lives in the
desktop keyring when there is one. Requests use HTTPS only, redirects are
never followed (so a key cannot be forwarded elsewhere) and error messages
never contain a key or webhook address.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlsplit

from . import __version__, osinfo
from .export import build_payload
from .models import CheckResult, Status
from .runner import IS_WINDOWS, CollectionError
from .snapshot import as_list

SECRETS = ("abuseipdb_key", "virustotal_key", "webhook_url", "supabase_key", "ai_key")
DEFAULTS = {"supabase_url": "", "alert_auto": False, "alert_anonymize": False,
            "sync_auto": False, "sync_anonymize": True, "update_check": True,
            # the cloud assistant is off until the engineer opts in and accepts the privacy notice
            "ai_cloud": False, "ai_notice_ack": False, "ai_provider": "gemini", "ai_model": "gemini-2.5-flash",
            "ai_endpoint": ""}
MAX_LOOKUPS = 20
MAX_CONFIG_BYTES = 1_000_000       # the real file is a few KB; refuse to parse anything absurd
MAX_SETTING_CHARS = 2048
SUPABASE_TABLE = "netgit_reports"
LAYER = "Threat intelligence"

# Insert-only: the anon/publishable key can add reports but never read, change or delete them.
SUPABASE_SQL = """create table public.netgit_reports (
  id          bigint generated always as identity primary key,
  created_at  timestamptz not null default now(),
  hostname    text,
  generated   text,
  verdict     text,
  fail_count  integer,
  warn_count  integer,
  anonymized  boolean,
  app_version text,
  report      jsonb not null check (pg_column_size(report) < 262144)
);
alter table public.netgit_reports enable row level security;
revoke all on public.netgit_reports from anon, authenticated;
grant insert on public.netgit_reports to anon;
create policy "netgit insert only" on public.netgit_reports
  for insert to anon with check (true);
"""


class ConnectorError(RuntimeError):
    """Message is always safe to show: it contains no secrets."""


# -- encrypted storage ---------------------------------------------------------
class DpapiProtector:
    """Windows Data Protection API, current-user scope."""

    available = IS_WINDOWS

    def protect(self, data: bytes) -> bytes:
        return self._call("CryptProtectData", data)

    def unprotect(self, data: bytes) -> bytes:
        return self._call("CryptUnprotectData", data)

    def _call(self, name: str, data: bytes) -> bytes:
        if not self.available:
            raise ConnectorError("Windows DPAPI is only available on Windows.")
        import ctypes
        from ctypes import wintypes

        class Blob(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        function = getattr(crypt32, name)
        function.restype = wintypes.BOOL
        function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                             ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        buffer = ctypes.create_string_buffer(data, len(data))
        source = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
        output = Blob()
        ui_forbidden = 0x1
        if not function(ctypes.byref(source), None, None, None, None, ui_forbidden, ctypes.byref(output)):
            raise ConnectorError(f"Windows could not process the stored key (error {ctypes.get_last_error()}).")
        try:
            return ctypes.string_at(output.data, output.size)
        finally:
            kernel32.LocalFree(output.data)


MAGIC = b"NG1"
KEYRING_SERVICE, KEYRING_USER = "NetGit", "master-key"


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks, counter = [], 0
    while sum(map(len, blocks)) < length:
        blocks.append(hmac.new(key, b"enc" + nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest())
        counter += 1
    return b"".join(blocks)[:length]


def seal(key: bytes, data: bytes, nonce: bytes | None = None) -> bytes:
    """Encrypt-then-MAC with standard-library HMAC-SHA256 only: MAGIC + nonce + ciphertext + tag."""
    nonce = nonce or os.urandom(16)
    body = bytes(a ^ b for a, b in zip(data, _keystream(key, nonce, len(data))))
    tag = hmac.new(key, b"mac" + MAGIC + nonce + body, hashlib.sha256).digest()
    return MAGIC + nonce + body + tag


def unseal(key: bytes, blob: bytes) -> bytes:
    if len(blob) < len(MAGIC) + 16 + 32 or not blob.startswith(MAGIC):
        raise ConnectorError("The stored key is damaged.")
    nonce, body, tag = blob[3:19], blob[19:-32], blob[-32:]
    if not hmac.compare_digest(tag, hmac.new(key, b"mac" + MAGIC + nonce + body, hashlib.sha256).digest()):
        raise ConnectorError("The stored key does not match this account's key.")
    return bytes(a ^ b for a, b in zip(body, _keystream(key, nonce, len(body))))


class LinuxProtector:
    """Encrypts secrets with a per-user master key.

    The key comes from the desktop keyring (Secret Service) when `keyring` can reach one, otherwise from a
    0600 file next to the config. This keeps secrets out of casual view (backups, screen shares, a stray
    `cat`); it cannot stop other software running as the same user, and the Settings text says so.
    """

    def __init__(self, key_file: Path | None = None, use_keyring: bool = True, keyring_module=None):
        self.key_file = Path(key_file) if key_file else osinfo.config_dir() / "master.key"
        self.use_keyring, self._keyring, self._key = use_keyring, keyring_module, None
        self.backend = ""

    @property
    def available(self) -> bool:
        return osinfo.IS_LINUX or self._keyring is not None or self.key_file.parent.exists()

    def _keyring_backend(self):
        if not self.use_keyring:
            return None
        module = self._keyring
        if module is None:
            try:
                import keyring as module
                from keyring.backends import fail
                if isinstance(module.get_keyring(), fail.Keyring):
                    return None
            except Exception:
                return None
        return module

    def _master(self) -> bytes:
        if self._key:
            return self._key
        module = self._keyring_backend()
        if module is not None:
            try:
                stored = module.get_password(KEYRING_SERVICE, KEYRING_USER)
                if not stored:
                    stored = base64.b64encode(os.urandom(32)).decode()
                    module.set_password(KEYRING_SERVICE, KEYRING_USER, stored)
                self._key, self.backend = base64.b64decode(stored), "the desktop keyring"
                return self._key
            except Exception:
                pass            # locked or unavailable keyring: fall back to the private key file
        self._key, self.backend = self._file_key(), "a private key file (0600)"
        return self._key

    def _file_key(self) -> bytes:
        try:
            raw = self.key_file.read_bytes()
            if len(raw) == 32:
                return raw
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise ConnectorError(f"The key file could not be read: {exc.strerror or exc}") from exc
        try:
            self.key_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            descriptor = os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(key := os.urandom(32))
            return key
        except FileExistsError:
            return self._file_key()
        except OSError as exc:
            raise ConnectorError(f"The key file could not be created: {exc.strerror or exc}") from exc

    def protect(self, data: bytes) -> bytes:
        return seal(self._master(), data)

    def unprotect(self, data: bytes) -> bytes:
        return unseal(self._master(), data)


def default_protector():
    return LinuxProtector() if osinfo.IS_LINUX else DpapiProtector()


def config_path() -> Path:
    return osinfo.config_dir() / "config.json"


def private_dir(path: Path) -> None:
    """Create a config directory that only this user can enter (0700 on Linux)."""
    path.mkdir(parents=True, exist_ok=True)
    if not IS_WINDOWS:
        try:
            if path.stat().st_mode & 0o077:
                os.chmod(path, 0o700)
        except OSError:
            pass


class ConfigStore:
    def __init__(self, path: Path | None = None, protector=None):
        self.path = Path(path) if path else config_path()
        self.protector = protector or default_protector()
        self.warning = ""
        self._secrets: dict[str, str] = {}      # name -> base64 ciphertext
        self._settings = dict(DEFAULTS)
        self._lock = threading.RLock()
        self.load()

    @property
    def can_store(self) -> bool:
        return bool(getattr(self.protector, "available", True))

    def load(self) -> None:
        if not self.path.is_file():
            return
        if not IS_WINDOWS:
            try:
                if self.path.stat().st_mode & 0o077:
                    os.chmod(self.path, 0o600)       # an older or hand-edited file: lock it down
                private_dir(self.path.parent)
            except OSError:
                pass
        try:
            if self.path.stat().st_size > MAX_CONFIG_BYTES:
                raise ValueError("file too large")
            data = json.loads(self.path.read_text(encoding="utf-8"))
            secrets = {k: v for k, v in data.get("secrets", {}).items() if k in SECRETS and isinstance(v, str)}
            saved = data.get("settings", {})
            # strict types: bool("false") is True, so a hand-edited value must never be coerced into a consent flag
            settings = {k: saved[k] for k, v in DEFAULTS.items()
                        if k in saved and type(saved[k]) is type(v)
                        and (not isinstance(v, str) or len(saved[k]) <= MAX_SETTING_CHARS)}
        except (OSError, ValueError, AttributeError, TypeError) as exc:
            self.warning = f"The saved settings could not be read ({type(exc).__name__}); starting empty."
            try:
                os.replace(self.path, self.path.with_suffix(".json.bad"))
            except OSError:
                pass
            return
        self._secrets = secrets
        self._settings.update(settings)

    def save(self) -> None:
        content = json.dumps({"version": 1, "secrets": self._secrets, "settings": self._settings}, indent=2)
        temporary = None
        try:
            private_dir(self.path.parent)
            handle, temporary = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")     # created 0600
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                if not IS_WINDOWS:
                    os.fchmod(stream.fileno(), 0o600)
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())          # the old file is replaced only once the new one is on disk
            os.replace(temporary, self.path)
            temporary = None
        except OSError as exc:
            raise ConnectorError(f"Could not save settings: {exc.strerror or exc}") from exc
        finally:
            if temporary:                          # a failed save must not leave an encrypted-keys file behind
                try:
                    os.unlink(temporary)
                except OSError:
                    pass

    def has(self, name: str) -> bool:
        return name in self._secrets

    def secret(self, name: str) -> str:
        with self._lock:
            stored = self._secrets.get(name)
        if not stored:
            return ""
        try:
            return self.protector.unprotect(base64.b64decode(stored)).decode("utf-8")
        except (ValueError, ConnectorError) as exc:
            raise ConnectorError("A saved key cannot be decrypted by this user account. "
                                 "Remove it and enter it again.") from exc

    def update(self, secrets: dict | None = None, settings: dict | None = None) -> None:
        """Apply and save. An empty secret removes it. All or nothing."""
        with self._lock:
            new_secrets, new_settings = dict(self._secrets), dict(self._settings)
            for name, value in (secrets or {}).items():
                if name not in SECRETS:
                    raise KeyError(name)
                value = value.strip()
                if value:
                    new_secrets[name] = base64.b64encode(self.protector.protect(value.encode())).decode()
                else:
                    new_secrets.pop(name, None)
            for name, value in (settings or {}).items():
                if name not in DEFAULTS:
                    raise KeyError(name)
                if type(value) is not type(DEFAULTS[name]):
                    raise ConnectorError(f"Setting {name} has the wrong type.")
                new_settings[name] = value
            old = self._secrets, self._settings
            self._secrets, self._settings = new_secrets, new_settings
            try:
                self.save()
            except ConnectorError:
                self._secrets, self._settings = old
                raise

    def setting(self, name: str):
        return self._settings[name]


# -- validation ----------------------------------------------------------------
def _https(url: str, what: str):
    url = url.strip()
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or any(c.isspace() or ord(c) < 32 for c in url):
        raise ConnectorError(f"The {what} must be a complete https:// address.")
    if parts.username or parts.password:
        raise ConnectorError(f"The {what} must not contain a user name or password.")
    return parts


def validate_api_key(value: str) -> str:
    value = value.strip()
    if not 16 <= len(value) <= 200 or not value.isascii() or not value.isalnum():
        raise ConnectorError("That does not look like an API key (letters and digits only).")
    return value


def webhook_kind(url: str) -> str:
    host = _https(url, "webhook URL").hostname.lower()
    if host == "hooks.slack.com":
        return "slack"
    if host.endswith((".webhook.office.com", ".logic.azure.com", ".powerplatform.com", ".powerautomate.com")):
        return "teams"
    return "generic"


def validate_supabase_url(url: str) -> str:
    parts = _https(url, "Supabase URL")
    if parts.path.rstrip("/") not in ("", "/rest/v1") or parts.query or parts.fragment:
        raise ConnectorError("Enter only the project URL, such as https://abcd1234.supabase.co")
    return f"https://{parts.netloc}"


def validate_supabase_key(key: str) -> str:
    """Accept public keys only. Secret keys bypass row-level security and must not sit on office PCs."""
    key = key.strip()
    if key.startswith("sb_publishable_"):
        return key
    if key.startswith("sb_secret_"):
        raise ConnectorError("That is a secret key. Use the publishable (or legacy anon) key.")
    try:
        body = key.split(".")[1]
        role = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))).get("role")
    except (IndexError, ValueError, AttributeError):
        raise ConnectorError("That does not look like a Supabase publishable or anon key.") from None
    if role != "anon":
        raise ConnectorError(f"That key has the '{role}' role. Use the publishable (or legacy anon) key.")
    return key


# -- HTTP ----------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Http:
    def request(self, method: str, url: str, headers: dict, body: bytes | None = None,
                timeout: float = 15) -> tuple[int, bytes]:
        request = urllib.request.Request(url, data=body, method=method, headers={
            "User-Agent": f"NetGit/{__version__}", **headers})
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=timeout) as response:
                return response.status, response.read(1_000_000)
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, exc.read(4000)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", exc)
            # only the exception type and OS text: some messages repeat the full URL
            text = getattr(reason, "strerror", None) or type(reason).__name__
            raise ConnectorError(f"Could not connect: {text}") from None


# -- active connections --------------------------------------------------------
CONNECTIONS_SCRIPT = (
    "$names=@{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $names[[int]$_.Id]=$_.ProcessName };"
    "$c=@(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.State -eq 'Established' } | ForEach-Object {"
    " @{remote=[string]$_.RemoteAddress;port=[int]$_.RemotePort;process=[string]$names[[int]$_.OwningProcess]} });"
    "$n=@(Get-NetNeighbor -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Unreachable' } |"
    " ForEach-Object { [string]$_.IPAddress });"
    "ConvertTo-Json -InputObject @{connections=$c;neighbors=$n} -Depth 4 -Compress"
)


@dataclass
class Peer:
    ip: str
    count: int = 0
    ports: set = field(default_factory=set)
    processes: set = field(default_factory=set)

    def describe(self) -> str:
        if not self.count:
            return "Seen in the ARP / neighbor table"
        ports = ", ".join(str(p) for p in sorted(self.ports)[:6])
        programs = ", ".join(sorted(self.processes)[:4]) or "unknown process"
        return f"{self.count} connection(s) to port {ports} by {programs}"


def public_address(text: str) -> str:
    """Normalised address if it is routable on the public internet, otherwise ''."""
    try:
        address = ipaddress.ip_address(str(text).split("%")[0])
    except ValueError:
        return ""
    address = getattr(address, "ipv4_mapped", None) or address
    return str(address) if address.is_global and not address.is_multicast else ""


def external_peers(data: dict) -> list[Peer]:
    peers: dict[str, Peer] = {}
    for item in as_list(data.get("connections")):
        ip = public_address(item.get("remote", ""))
        if not ip:
            continue
        peer = peers.setdefault(ip, Peer(ip))
        peer.count += 1
        peer.ports.add(int(item.get("port") or 0))
        if item.get("process"):
            peer.processes.add(item["process"])
    for text in as_list(data.get("neighbors")):
        ip = public_address(text)
        if ip:
            peers.setdefault(ip, Peer(ip))
    return sorted(peers.values(), key=lambda p: (-p.count, p.ip))


def parse_ss(text: str) -> list[dict]:
    """Established TCP connections from `ss -H -t -n -p state established`."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        peer = parts[3]
        host, _, port = peer.rpartition(":")
        process = ""
        if len(parts) > 4:
            match = re.search(r'\(\("([^"]+)"', parts[4])
            process = match.group(1) if match else ""
        if port.isdigit():
            out.append({"remote": host.strip("[]").split("%")[0], "port": int(port), "process": process})
    return out


def collect_peers(runner) -> list[Peer]:
    if getattr(runner, "platform", "Windows") == "Linux":
        res = runner.run(["ss", "-H", "-t", "-n", "-p", "state", "established"], timeout=15)
        if not res.ran:
            raise CollectionError(res.error or "ss did not run")
        neigh = runner.run(["ip", "-j", "neigh", "show"], timeout=10)
        try:
            neighbors = [row.get("dst", "") for row in json.loads(neigh.stdout or "[]")]
        except ValueError:
            neighbors = []
        return external_peers({"connections": parse_ss(res.stdout), "neighbors": neighbors})
    return external_peers(runner.ps_json(CONNECTIONS_SCRIPT, timeout=30))


# -- threat intelligence -------------------------------------------------------
class ServiceStopped(ConnectorError):
    """Further requests to this service are pointless during this run."""


def _lookup(http, service: str, url: str, headers: dict) -> dict:
    status, body = http.request("GET", url, {"Accept": "application/json", **headers})
    if status in (401, 403):
        raise ServiceStopped(f"{service} rejected the API key (HTTP {status}).")
    if status == 429:
        raise ServiceStopped(f"{service} quota reached (HTTP 429). Try again later.")
    if status != 200:
        raise ConnectorError(f"{service} returned HTTP {status}.")
    try:
        return json.loads(body)["data"]
    except (ValueError, KeyError, TypeError):
        raise ConnectorError(f"{service} sent an unexpected reply.") from None


def abuseipdb(http, key: str, ip: str) -> dict:
    data = _lookup(http, "AbuseIPDB", "https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress="
                   + quote(ip, safe=""), {"Key": key})
    return {"score": int(data.get("abuseConfidenceScore") or 0), "reports": int(data.get("totalReports") or 0),
            "owner": data.get("isp") or "", "country": data.get("countryCode") or "",
            "whitelisted": bool(data.get("isWhitelisted"))}


def virustotal(http, key: str, ip: str) -> dict:
    data = _lookup(http, "VirusTotal", "https://www.virustotal.com/api/v3/ip_addresses/" + quote(ip, safe=""),
                   {"x-apikey": key})
    attributes = data.get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or {}
    return {"malicious": int(stats.get("malicious") or 0), "suspicious": int(stats.get("suspicious") or 0),
            "engines": sum(int(v or 0) for v in stats.values()),
            "owner": attributes.get("as_owner") or "", "country": attributes.get("country") or ""}


class RateLimiter:
    """At most `calls` within any `period` seconds; waiting can be cancelled."""

    def __init__(self, calls: int = 4, period: float = 60, clock=time.monotonic):
        self.calls, self.period, self.clock = calls, period, clock
        self._recent: deque = deque()

    def delay(self) -> float:
        now = self.clock()
        while self._recent and now - self._recent[0] >= self.period:
            self._recent.popleft()
        return 0 if len(self._recent) < self.calls else self.period - (now - self._recent[0])

    def wait(self, cancel: threading.Event, notify=None) -> bool:
        while True:
            pause = self.delay()
            if pause <= 0:
                self._recent.append(self.clock())
                return True
            if notify:
                notify(pause)
            if cancel.wait(min(pause, 1.0)):
                return False


def verdict(peer: Peer, abuse: dict | None, vt: dict | None, problems: list[str]) -> CheckResult:
    score = abuse["score"] if abuse else 0
    bad, odd = (vt["malicious"], vt["suspicious"]) if vt else (0, 0)
    facts, details = [], [peer.describe()]
    if abuse:
        facts.append(f"AbuseIPDB confidence {score}% from {abuse['reports']} report(s)")
        if abuse["whitelisted"]:
            details.append("AbuseIPDB lists this address as whitelisted.")
    if vt:
        facts.append(f"VirusTotal {bad} malicious, {odd} suspicious of {vt['engines']} engines")
    owner = (abuse or {}).get("owner") or (vt or {}).get("owner")
    country = (abuse or {}).get("country") or (vt or {}).get("country")
    if owner or country:
        details.append(f"Owner: {owner or 'unknown'}  ({country or '??'})")
    details += problems
    advice, command = "", ""
    if score >= 75 or bad >= 3:
        status = Status.FAIL
    elif score >= 25 or bad >= 1 or odd >= 2:
        status = Status.WARN
    elif not (abuse or vt):
        status = Status.SKIP
    elif problems:
        status = Status.INFO          # only partly checked, so not a pass
    else:
        status = Status.PASS
    if status in (Status.FAIL, Status.WARN):
        advice = ("Identify the program using this connection and confirm it is expected. If it is not, "
                  "disconnect the PC from the network and follow your incident process.")
        command = f"netstat -ano | findstr {peer.ip}"
    if abuse:
        details.append(f"https://www.abuseipdb.com/check/{peer.ip}")
    if vt:
        details.append(f"https://www.virustotal.com/gui/ip-address/{peer.ip}")
    summary = "; ".join(facts) + "." if facts else "Could not be checked."
    return CheckResult(status, summary, details=details, recommendation=advice, fix_command=command,
                       check_id=f"ip_{peer.ip}", title=peer.ip, layer=LAYER)


def check_peers(http, peers: list[Peer], abuse_key: str, vt_key: str, limiter: RateLimiter,
                cancel: threading.Event, progress=lambda text: None) -> list[CheckResult]:
    """AbuseIPDB first, so the scarce VirusTotal quota goes to the worst addresses first."""
    if not (abuse_key or vt_key):
        raise ConnectorError("Save an AbuseIPDB or VirusTotal API key first.")
    peers = peers[:MAX_LOOKUPS]
    answers = {p.ip: {"abuse": None, "vt": None, "problems": []} for p in peers}

    def query(service, slot, function, key, ordered, gate=None):
        stopped = ""
        for number, peer in enumerate(ordered, 1):
            entry = answers[peer.ip]
            if cancel.is_set():
                stopped = stopped or "Cancelled before this address was checked."
            if not stopped and gate and not gate.wait(cancel, lambda s, n=number: progress(
                    f"{service} rate limit: waiting {s:.0f} s ({n} of {len(ordered)})")):
                stopped = "Cancelled before this address was checked."
            if stopped:
                entry["problems"].append(f"{service}: {stopped}")
                continue
            progress(f"{service}: {peer.ip} ({number} of {len(ordered)})")
            try:
                entry[slot] = function(http, key, peer.ip)
            except ServiceStopped as exc:
                stopped = str(exc)
                entry["problems"].append(stopped)
            except ConnectorError as exc:
                entry["problems"].append(f"{service}: {exc}")

    if abuse_key:
        query("AbuseIPDB", "abuse", abuseipdb, abuse_key, peers)
    if vt_key:
        ordered = sorted(peers, key=lambda p: -(answers[p.ip]["abuse"] or {}).get("score", 0))
        query("VirusTotal", "vt", virustotal, vt_key, ordered, limiter)
    results = [verdict(p, answers[p.ip]["abuse"], answers[p.ip]["vt"], answers[p.ip]["problems"])
               for p in peers]
    order = [Status.FAIL, Status.WARN, Status.INFO, Status.SKIP, Status.PASS]
    return sorted(results, key=lambda r: order.index(r.status))


# -- chat alerts ---------------------------------------------------------------
def is_critical(report) -> bool:
    return not report.cancelled and report.counts()["FAIL"] > 0


def alert_lines(report, analysis, anonymize: bool) -> tuple[str, list[str]]:
    payload = build_payload(report, analysis, anonymize)
    failed = [r for r in payload["results"] if r["status"] == "FAIL"]
    system = payload["system"]
    title = f"NetGit alert: {len(failed)} failed check(s) on {system.get('hostname')}"
    if not failed:
        title = f"NetGit report: no failed checks on {system.get('hostname')}"
    lines = [f"Time: {payload['generated']}   Local IP: {system.get('local_ip')}"]
    summary = (payload.get("analysis") or {}).get("summary")
    if summary:
        lines.append(summary)
    lines += [f"FAIL - {r['title']}: {r['summary']}" for r in failed[:8]]
    if len(failed) > 8:
        lines.append(f"...and {len(failed) - 8} more.")
    lines += [f"Next step {n}: {step}" for n, step in
              enumerate(((payload.get("analysis") or {}).get("steps") or [])[:3], 1)]
    return title, [line[:600] for line in lines]


def webhook_body(kind: str, title: str, lines: list[str]) -> dict:
    if kind == "teams":   # Adaptive Card, as Teams Workflows webhooks expect
        def block(text, **extra):
            # system data must not be able to form a markdown link
            return {"type": "TextBlock", "text": text.replace("](", "] ("), "wrap": True, **extra}
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                        "version": "1.4", "body": [block(title, weight="Bolder", size="Medium"),
                                                   *[block(line) for line in lines]]}}]}

    def escape(text):     # also stops host data from forming <!channel> mentions
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return {"text": "\n".join([f"*{escape(title)}*", *map(escape, lines)])}


def send_webhook(http, url: str, title: str, lines: list[str]) -> str:
    kind = webhook_kind(url)
    body = json.dumps(webhook_body(kind, title, lines)).encode()
    status, _ = http.request("POST", url.strip(), {"Content-Type": "application/json"}, body)
    if not 200 <= status < 300:
        raise ConnectorError(f"The webhook returned HTTP {status}. Check that the URL is current.")
    return {"slack": "Slack", "teams": "Teams", "generic": "webhook"}[kind]


# -- cloud sync ----------------------------------------------------------------
def supabase_row(payload: dict) -> dict:
    return {"hostname": payload["system"].get("hostname"), "generated": payload["generated"],
            "verdict": (payload.get("analysis") or {}).get("verdict"),
            "fail_count": payload["counts"].get("FAIL", 0), "warn_count": payload["counts"].get("WARN", 0),
            "anonymized": payload["anonymized"], "app_version": payload["app_version"], "report": payload}


def test_row() -> dict:
    return {"hostname": "netgit-connection-test", "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "verdict": "test", "fail_count": 0, "warn_count": 0, "anonymized": True,
            "app_version": __version__, "report": {"test": True}}


def supabase_insert(http, url: str, key: str, row: dict) -> None:
    url, key = validate_supabase_url(url), validate_supabase_key(key)
    headers = {"apikey": key, "Content-Type": "application/json", "Prefer": "return=minimal"}
    if not key.startswith("sb_"):       # legacy anon keys are JWTs and also go in Authorization
        headers["Authorization"] = f"Bearer {key}"
    status, body = http.request("POST", f"{url}/rest/v1/{SUPABASE_TABLE}", headers,
                                json.dumps(row).encode())
    if status in (200, 201, 204):
        return
    try:
        message = str(json.loads(body).get("message", ""))[:160].replace(key, "<key>")
    except (ValueError, AttributeError):
        message = ""
    if status == 404:
        message = message or "table not found; run the setup SQL"
    raise ConnectorError(f"Supabase returned HTTP {status}" + (f": {message}" if message else "."))
