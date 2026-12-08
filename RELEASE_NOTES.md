## NetGit 4.1.0

**Windows and Linux, read-only, offline-first.** NetGit never changes system settings and sends nothing
anywhere unless you opt in.

### What's new

- **Linux support.** A native `netgit-linux-x86_64` binary with Linux-specific checks (`ip`, `/sys`, `/proc`,
  `systemctl`) and platform-aware diagnosis rules. Config lives in `~/.config/NetGit` (0700/0600).
- **NetGit AI Assistant.** An offline agent that answers from your scan (nothing leaves the PC), plus an optional
  cloud mode with your own key. Everything sent is masked first and "Preview" shows the exact text.
- **Faster start.** The window paints in about half a second here (was 1.5 to 2.5 s): pages load on first use,
  the adapter probe, update check and next-page build run after the window is up, glass textures are cached, and
  the build strips unused packages.
- **No more black boxes.** Minimizing, restoring or maximizing no longer redraws every canvas at a collapsed size;
  one debounced pass repaints on restore. The installer closes a running NetGit during an upgrade
  (`AppMutex`, `CloseApplications`), so there is no "DeleteFile failed; code 5".
- **Frosted glass redesign.** A rounded navigation rail with grouped sections, a pill and chevron on the active
  page and an update/verify card; a header with greeting, search, live environment pills, `Run Full 360° Scan` and
  `Refresh`; and a summary rail on the dashboard (result distribution, latency, DNS, open ports, TLS, Ask AI
  Assistant, Export Report) that collapses on narrow windows.
- **Progress ring.** The Full 360° Scan screen shows an animated ring with the current layer, elapsed time,
  `N / total checks` and live PASS / WARN / FAIL counters. `NETGIT_NO_EFFECTS=1` still turns effects off.
- **Verify downloads.** "Verify a download..." (sidebar and update banner) and `python cli.py verify <file>` check a
  file's SHA-256 against the checksums published with the release.
- **Hardening.** Stricter scanner target validation, bounded concurrency and output, safer redirect handling in the
  web audit, strict-typed settings, cleaner temp-file handling, private capture folders, and anonymization on every
  export by default (now also tokens, e-mail addresses, webhook URLs and user names in paths).

### Downloads

| File | For |
|---|---|
| `NetGit-Setup-v4.1.0.exe` | Windows installer (upgrades earlier versions in place) |
| `netgit.exe` | Windows portable |
| `netgit-linux-x86_64` | Linux x86-64 (`chmod +x`, then run; `sudo` for the privileged checks) |
| `SHA256SUMS.txt` | SHA-256 of the three files above |

### Before you run it

The executables are **not code-signed**, so Windows SmartScreen or antivirus software may warn. Check the SHA-256
first (values are also listed below): `Get-FileHash .\netgit.exe -Algorithm SHA256` on Windows or
`sha256sum netgit-linux-x86_64` on Linux, or use **Verify a download...** inside NetGit. When it matches,
SmartScreen's **More info > Run anyway** is safe. If it does not match, delete the file and download it again.
