"""Loopback-only, token-authenticated local HTTP bridge for NetGit browser fallback mode.

Used automatically on Linux when GTK/WebKit2GTK or Qt desktop bindings are absent, or when
explicitly requested via `--browser` / `NETGIT_BROWSER_UI=1`. Uses only the Python standard library.
"""
from __future__ import annotations

import hmac
import http.cookies
import http.server
import json
import mimetypes
import os
import queue
import re
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

from core import osinfo

from .paths import web_assets_dir

MAX_RPC_BYTES = 1_000_000
MAX_UPLOAD_BYTES = 50_000_000
SESSION_COOKIE_NAME = "netgit_token"

_STATIC_MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".txt": "text/plain; charset=utf-8",
}

_ASSET_ATTR_RE = re.compile(
    r"""\b(href|src)=("|')(?!https?://|data:|blob:|//|#|/_netgit/)([^"'?#]+\.(?:css|js|svg|png|ico|woff2))\2""",
    re.IGNORECASE,
)


def _static_content_type(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext in _STATIC_MIME_TYPES:
        return _STATIC_MIME_TYPES[ext]
    ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    if ctype.startswith("text/") or ctype == "application/javascript":
        return f"{ctype}; charset=utf-8"
    return ctype


def _render_browser_html(html_text: str, token: str) -> str:
    """Attach the session token to relative local asset tags and inject the NetGit bridge shim."""
    quoted = quote(token, safe="")
    rewritten = _ASSET_ATTR_RE.sub(
        lambda m: f"{m.group(1)}={m.group(2)}{m.group(3)}?token={quoted}{m.group(2)}",
        html_text,
    )
    bridge_tag = f'<script src="/_netgit/bridge.js?token={quoted}"></script>'
    app_script_re = re.compile(r'<script\b[^>]*\bsrc=("|\')app\.js\?token=[^"\']+\1[^>]*></script>')
    match = app_script_re.search(rewritten)
    if match:
        return f"{rewritten[:match.start()]}{bridge_tag}\n  {rewritten[match.start():]}"
    if "</head>" in rewritten:
        return rewritten.replace("</head>", f"  {bridge_tag}\n</head>", 1)
    if "</body>" in rewritten:
        return rewritten.replace("</body>", f"  {bridge_tag}\n</body>", 1)
    return rewritten + bridge_tag

_BRIDGE_JS = r"""(() => {
  'use strict';
  const TOKEN = __NETGIT_TOKEN__;
  const baseHeaders = { 'X-NetGit-Token': TOKEN };

  function triggerDownload(url, filename) {
    const a = document.createElement('a');
    a.href = url;
    if (filename) a.download = filename;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => a.remove(), 250);
  }

  function browserPickUpload(accept) {
    return new Promise((resolve) => {
      const inp = document.createElement('input');
      inp.type = 'file';
      if (accept) inp.accept = accept;
      inp.style.display = 'none';
      let settled = false;
      const done = (val) => {
        if (settled) return;
        settled = true;
        inp.remove();
        resolve(val);
      };
      inp.addEventListener('change', async () => {
        const file = inp.files && inp.files[0];
        if (!file) return done({ ok: false, cancelled: true });
        try {
          const resp = await fetch(`/_netgit/upload?name=${encodeURIComponent(file.name)}`, {
            method: 'POST',
            headers: { ...baseHeaders, 'Content-Type': 'application/octet-stream' },
            body: await file.arrayBuffer(),
          });
          done(await resp.json());
        } catch (err) {
          done({ ok: false, error: String(err) });
        }
      });
      window.addEventListener('focus', () => setTimeout(() => done({ ok: false, cancelled: true }), 400), { once: true });
      document.body.appendChild(inp);
      inp.click();
    });
  }

  async function callRpc(method, args) {
    if (method === 'pick_verify_file') {
      return browserPickUpload('');
    }
    if (method === 'compare_load_file' && args.length >= 2 && !args[1]) {
      const picked = await browserPickUpload('.json,application/json');
      if (!picked.ok || !picked.path) return picked;
      args = [args[0], picked.path];
    }
    if (method === 'open_xml_file' && (!args.length || !args[0])) {
      const picked = await browserPickUpload('.xml,text/xml,application/xml');
      if (!picked.ok || !picked.path) return picked;
      args = [picked.path];
    }
    const resp = await fetch(`/_netgit/api/${encodeURIComponent(method)}`, {
      method: 'POST',
      headers: { ...baseHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ args }),
    });
    const out = await resp.json();
    if (out && out.download_url) {
      triggerDownload(out.download_url, out.download_name || '');
    }
    return out;
  }

  window.pywebview = {
    api: new Proxy({}, {
      get(_target, prop) {
        return (...args) => callRpc(String(prop), args);
      },
    }),
  };

  function connectEvents() {
    if (typeof EventSource === 'undefined') return;
    const es = new EventSource(`/_netgit/events?token=${encodeURIComponent(TOKEN)}`);
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (window.__netgitEvent) window.__netgitEvent(msg);
      } catch (_e) {}
    };
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      connectEvents();
      window.dispatchEvent(new Event('pywebviewready'));
    });
  } else {
    connectEvents();
    window.dispatchEvent(new Event('pywebviewready'));
  }
})();
"""


def has_graphical_session() -> bool:
    """True when the current Linux session has an X11 or Wayland display server (or non-Linux desktop)."""
    if not osinfo.IS_LINUX:
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def open_browser_url(url: str) -> bool:
    """Open a local URL cleanly in the user's browser, dropping sudo elevation on Linux when possible."""
    import webbrowser
    if not osinfo.IS_LINUX:
        return bool(webbrowser.open(url))

    sudo_user = os.environ.get("SUDO_USER", "").strip()
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root and sudo_user and re.fullmatch(r"[A-Za-z0-9_.-]+", sudo_user):
        xdg = shutil.which("xdg-open")
        if xdg:
            try:
                subprocess.Popen(
                    ["su", "-s", "/bin/sh", sudo_user, "-c", f'"{xdg}" "$1"', "_", url],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return True
            except OSError:
                pass
    try:
        return bool(webbrowser.open(url))
    except Exception:
        return False


class LocalBrowserServer:
    """Localhost-only HTTP/SSE server exposing NetGit's pywebview bridge API to a local browser."""

    def __init__(self, bridge, assets_dir: Path | None = None) -> None:
        self.bridge = bridge
        self.assets_dir = (assets_dir or web_assets_dir()).resolve()
        self.token = secrets.token_urlsafe(32)
        self._subscribers: set[queue.Queue] = set()
        self._sub_lock = threading.Lock()
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    @property
    def port(self) -> int:
        if self._httpd is None:
            return 0
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def entry_url(self, page: str = "index.html") -> str:
        name = page.lstrip("/") or "index.html"
        return f"{self.base_url}/{name}?token={quote(self.token)}"

    def broadcast(self, event_name: str, payload: dict[str, Any]) -> None:
        data = json.dumps({"event": event_name, "data": payload}, ensure_ascii=False)
        with self._sub_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(data)
            except queue.Full:
                pass

    def _allowed_method(self, name: str) -> Any | None:
        if not name or name.startswith("_") or name in ("attach_window", "attach_browser", "shutdown"):
            return None
        if name not in type(self.bridge).__dict__ and not hasattr(self.bridge, name):
            return None
        attr = getattr(self.bridge, name, None)
        return attr if callable(attr) else None

    def start(self) -> str:
        server_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _extract_cookie_token(self) -> str:
                raw_cookie = self.headers.get("Cookie") or ""
                if not raw_cookie:
                    return ""
                try:
                    jar = http.cookies.SimpleCookie()
                    jar.load(raw_cookie)
                    morsel = jar.get(SESSION_COOKIE_NAME)
                    return morsel.value if morsel is not None else ""
                except (http.cookies.CookieError, ValueError):
                    return ""

            def _check_auth(self, parsed) -> bool:
                host = (self.headers.get("Host") or "").split(":")[0].lower()
                if host not in ("127.0.0.1", "localhost"):
                    self._send_json(403, {"ok": False, "error": "Forbidden host"})
                    return False
                qs = parse_qs(parsed.query)
                candidates = (
                    (qs.get("token") or [""])[0],
                    self.headers.get("X-NetGit-Token") or "",
                    self._extract_cookie_token(),
                )
                if not any(candidate and hmac.compare_digest(candidate, server_ref.token) for candidate in candidates):
                    self._send_json(403, {"ok": False, "error": "Invalid or missing session token"})
                    return False
                return True

            def _send_bytes(self, code: int, body: bytes, content_type: str, extra_headers: dict[str, str] | None = None) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, code: int, payload: Any) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_bytes(code, raw, "application/json; charset=utf-8")

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = unquote(parsed.path)
                if not self._check_auth(parsed):
                    return

                if path == "/_netgit/bridge.js":
                    script = _BRIDGE_JS.replace("__NETGIT_TOKEN__", json.dumps(server_ref.token)).encode("utf-8")
                    self._send_bytes(200, script, "application/javascript; charset=utf-8")
                    return

                if path == "/_netgit/events":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    q: queue.Queue[str | None] = queue.Queue(maxsize=256)
                    with server_ref._sub_lock:
                        server_ref._subscribers.add(q)
                    try:
                        self.wfile.write(b": connected\n\n")
                        self.wfile.flush()
                        while not server_ref._stop_event.is_set():
                            try:
                                item = q.get(timeout=15.0)
                            except queue.Empty:
                                self.wfile.write(b": keepalive\n\n")
                                self.wfile.flush()
                                continue
                            if item is None:
                                break
                            self.wfile.write(f"data: {item}\n\n".encode("utf-8"))
                            self.wfile.flush()
                    except (OSError, BrokenPipeError):
                        pass
                    finally:
                        with server_ref._sub_lock:
                            server_ref._subscribers.discard(q)
                    return

                if path == "/_netgit/download":
                    qs = parse_qs(parsed.query)
                    fname = Path((qs.get("file") or [""])[0]).name
                    allowed_dirs = [server_ref.bridge.export_dir()]
                    if server_ref.bridge._last_export_path:
                        allowed_dirs.append(Path(server_ref.bridge._last_export_path).parent)
                    ep_out = getattr(server_ref.bridge, "_ep_last_outcome", None) or {}
                    if isinstance(ep_out, dict) and ep_out.get("report_dir"):
                        allowed_dirs.append(Path(str(ep_out["report_dir"])))
                    target = None
                    for d in allowed_dirs:
                        cand = (d / fname).resolve()
                        if cand.is_file() and cand.is_relative_to(d.resolve()):
                            target = cand
                            break
                    if target is None:
                        self._send_json(404, {"ok": False, "error": "File not found"})
                        return
                    ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
                    self._send_bytes(
                        200,
                        target.read_bytes(),
                        ctype,
                        {"Content-Disposition": f'attachment; filename="{target.name}"'},
                    )
                    return

                rel = "index.html" if path in ("", "/") else path.lstrip("/")
                try:
                    resolved = (server_ref.assets_dir / rel).resolve()
                except OSError:
                    self._send_json(404, {"ok": False, "error": "Invalid path"})
                    return
                if not resolved.is_relative_to(server_ref.assets_dir) or not resolved.is_file():
                    self._send_json(404, {"ok": False, "error": "Not found"})
                    return

                if resolved.suffix.lower() == ".html":
                    text = _render_browser_html(resolved.read_text(encoding="utf-8"), server_ref.token)
                    extra_headers = {
                        "Set-Cookie": f"{SESSION_COOKIE_NAME}={server_ref.token}; HttpOnly; SameSite=Strict; Path=/"
                    }
                    self._send_bytes(200, text.encode("utf-8"), "text/html; charset=utf-8", extra_headers)
                    return

                self._send_bytes(200, resolved.read_bytes(), _static_content_type(resolved.name))

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = unquote(parsed.path)
                if not self._check_auth(parsed):
                    return

                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
                    return

                if path == "/_netgit/upload":
                    if length <= 0 or length > MAX_UPLOAD_BYTES:
                        self._send_json(400, {"ok": False, "error": "Upload too large or empty"})
                        return
                    raw = self.rfile.read(length)
                    qs = parse_qs(parsed.query)
                    res = server_ref.bridge.save_uploaded_temp((qs.get("name") or ["upload.bin"])[0], raw)
                    self._send_json(200, res)
                    return

                if path.startswith("/_netgit/api/"):
                    method_name = path[len("/_netgit/api/"):]
                    fn = server_ref._allowed_method(method_name)
                    if fn is None:
                        self._send_json(404, {"ok": False, "error": f"Unknown API method: {method_name}"})
                        return
                    if length < 0 or length > MAX_RPC_BYTES:
                        self._send_json(400, {"ok": False, "error": "Request payload out of bounds"})
                        return
                    raw = self.rfile.read(length) if length else b"{}"
                    try:
                        body = json.loads(raw.decode("utf-8")) if raw else {}
                        args = body.get("args") or []
                        if not isinstance(args, list):
                            raise TypeError("args must be a list")
                        result = fn(*args)
                        self._send_json(200, result)
                    except Exception as exc:
                        self._send_json(500, {"ok": False, "error": str(exc)})
                    return

                self._send_json(404, {"ok": False, "error": "Not found"})

        class _Server(http.server.ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._httpd = _Server(("127.0.0.1", 0), Handler)
        self.bridge.attach_browser(self.base_url, self.token, self.broadcast)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True, name="netgit-browser-ui")
        self._thread.start()
        return self.entry_url("index.html")

    def wait(self, stop_event: threading.Event | None = None) -> None:
        while not self._stop_event.is_set():
            if stop_event is not None and stop_event.is_set():
                break
            time.sleep(0.25)

    def stop(self) -> None:
        self._stop_event.set()
        with self._sub_lock:
            for q in self._subscribers:
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass
            self._subscribers.clear()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        try:
            self.bridge.shutdown()
        except Exception:
            pass
