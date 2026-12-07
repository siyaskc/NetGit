"""Verify a downloaded NetGit file against the SHA-256 checksums published with the release.

The engineer chooses the file; NetGit hashes it on this PC and compares it with GitHub's published values
(or with a value they paste). Nothing is downloaded, installed or run, and the network is only used when
the Verify button is pressed without a pasted value.
"""
from __future__ import annotations

import queue
import threading
from tkinter import filedialog

import customtkinter as ctk

from core import __version__
from core.connectors import ConnectorError
from core.osinfo import IS_LINUX
from core.updater import Update, normalize_hash, published_checksums, verify_file

from . import theme as t
from .widgets import Badge, Card, WrapLabel, entry, primary_button, secondary_button

STATUS = {"match": ("VERIFIED", t.PASS), "mismatch": ("MISMATCH", t.FAIL),
          "unlisted": ("NOT VERIFIED", t.WARN), "unreferenced": ("NOT VERIFIED", t.WARN)}
HOW_TO = ("Get-FileHash .\\netgit.exe -Algorithm SHA256" if not IS_LINUX else "sha256sum ./netgit-linux-x86_64")
NOTE = ("The NetGit executables are not code-signed, so Windows SmartScreen may warn on first run. If the "
        "SHA-256 shows VERIFIED, choose More info, then Run anyway. On Linux, run chmod +x on the file first."
        if not IS_LINUX else
        "The NetGit executables are not code-signed. Once the SHA-256 shows VERIFIED, make the file "
        "executable with chmod +x and run it.")


class VerifyDialog(ctk.CTkToplevel):
    def __init__(self, master, http, update: Update | None = None, picker=filedialog.askopenfilename):
        super().__init__(master, fg_color=t.BG)
        self.title("Verify a download")
        self.geometry("640x560")
        self.minsize(560, 520)
        self.transient(master)
        self.http, self.update_info, self._picker = http, update, picker
        self.path = ""
        self.result = None
        self._events: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._busy = False
        self.protocol("WM_DELETE_WINDOW", self.close)

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=20, pady=18)
        ctk.CTkLabel(body, text="Verify a download", font=t.font(18, True), text_color=t.TEXT, anchor="w").pack(fill="x")
        WrapLabel(body, "Check that the file you downloaded is exactly what was published: its SHA-256 is "
                        "computed here and compared with the checksums on the GitHub release.",
                  12, color=t.TEXT_2).pack(fill="x", pady=(4, 12))

        card = self.card = Card(body)
        card.pack(fill="x")
        card.grid_columnconfigure(0, weight=1)
        self.file_label = ctk.CTkLabel(card, text="No file chosen", font=t.font(12), text_color=t.MUTED, anchor="w",
                                       width=10)
        self.file_label.grid(row=0, column=0, sticky="ew", padx=(16, 8), pady=(14, 6))
        secondary_button(card, "Choose file…", self.choose, width=120).grid(row=0, column=1, padx=(0, 14), pady=(14, 6))
        self.expected = entry(card, "Expected SHA-256 (optional). Leave empty to use the GitHub release.", width=10)
        self.expected.grid(row=1, column=0, columnspan=2, sticky="ew", padx=14, pady=6)
        row = ctk.CTkFrame(card, fg_color="transparent")
        row.grid(row=2, column=0, columnspan=2, sticky="ew", padx=14, pady=(6, 14))
        self.verify_button = primary_button(row, "Verify", self.start, width=110)
        self.verify_button.pack(side="left")
        self.status = ctk.CTkLabel(row, text="", font=t.font(11), text_color=t.MUTED, anchor="w")
        self.status.pack(side="left", padx=12)

        self.verdict = Card(body)
        self.badge = Badge(self.verdict, "", t.INFO, width=104)
        self.badge.pack(anchor="w", padx=16, pady=(14, 6))
        self.message = WrapLabel(self.verdict, "", 12, color=t.TEXT)
        self.message.pack(fill="x", padx=16)
        self.digest = ctk.CTkLabel(self.verdict, text="", font=t.font(11, mono=True), text_color=t.TEXT_2,
                                   anchor="w", justify="left", wraplength=560)
        self.digest.pack(fill="x", padx=16, pady=(8, 14))

        WrapLabel(body, NOTE, 11, color=t.MUTED).pack(fill="x", pady=(14, 2))
        WrapLabel(body, f"Checking by hand: {HOW_TO}", 11, color=t.MUTED, mono=True).pack(fill="x")
        self.after(100, self._poll)

    # -- actions -------------------------------------------------------------------------------------
    def choose(self):
        path = self._picker(parent=self, title="Choose the downloaded NetGit file")
        if path:
            self.path = str(path)
            self.file_label.configure(text=self.path.replace("\\", "/").rsplit("/", 1)[-1], text_color=t.TEXT)
            self.verdict.pack_forget()

    def start(self):
        if self._busy:
            return
        if not self.path:
            self._say("Choose the file to verify first.", t.WARN[1])
            return
        pasted = self.expected.get().strip()
        if pasted and not normalize_hash(pasted):
            self._say("That is not a SHA-256 value (64 hexadecimal characters).", t.FAIL[1])
            return
        self._busy = True
        self.verdict.pack_forget()
        self.verify_button.configure(state="disabled")
        self._say("Working…", t.TEXT_2)
        threading.Thread(target=self._work, args=(self.path, pasted), daemon=True).start()

    def _work(self, path: str, pasted: str):
        try:
            sums, version = {}, ""
            if not pasted:
                self._events.put(("status", "Reading the release checksums from GitHub…"))
                if self.update_info and self.update_info.checksums:
                    version, sums = self.update_info.version, self.update_info.checksums
                else:
                    version, sums = published_checksums(self.http)
            self._events.put(("status", "Computing SHA-256…"))
            self._events.put(("done", verify_file(path, sums, pasted, version, self._stop.is_set)))
        except InterruptedError:
            return
        except (OSError, ConnectorError) as exc:
            self._events.put(("error", getattr(exc, "strerror", None) or str(exc)))
        except Exception as exc:        # a helper must never leave the dialog stuck on "Working"
            self._events.put(("error", type(exc).__name__))

    def _poll(self):
        try:
            while True:
                kind, value = self._events.get_nowait()
                if kind == "status":
                    self._say(value, t.TEXT_2)
                else:
                    self._finish(kind, value)
        except queue.Empty:
            pass
        if not self._stop.is_set():
            self.after(100, self._poll)

    def _finish(self, kind, value):
        self._busy = False
        self.verify_button.configure(state="normal")
        if kind == "error":
            self._say(f"Could not verify: {value}", t.FAIL[1])
            return
        self.result = value
        label, colors = STATUS[value.status]
        self.badge.set(label, colors)
        self.message.configure(text=value.message)
        self.digest.configure(text=f"SHA-256 of your file:\n{value.actual}" +
                              (f"\nExpected:\n{value.expected}" if value.status == "mismatch" and value.expected else ""))
        self._say("", t.TEXT_2)
        self.verdict.pack(fill="x", pady=(12, 0), after=self.card)

    def _say(self, text: str, color: str):
        self.status.configure(text=text, text_color=color)

    def close(self):
        self._stop.set()
        self.destroy()
