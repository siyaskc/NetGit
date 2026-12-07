## NetGit 4.0.0

**Windows and Linux, read-only, offline-first.** NetGit never changes system settings and sends nothing
anywhere unless you opt in.

### What's new

- **Linux support.** A native `netgit-linux-x86_64` binary with Linux-specific checks (`ip`, `/sys`, `/proc`,
  `systemctl`) and platform-aware diagnosis rules. Config lives in `~/.config/NetGit` (0700/0600).
- **NetGit AI Assistant.** An offline agent that answers from your scan (nothing leaves the PC), plus an optional
  cloud mode with your own key. Everything sent is masked first and "Preview" shows the exact text.
- **Liquid Glass interface.** Frosted-glass cards, sidebar and header, same layout and the same fast scrolling.
- **Verify downloads.** "Verify a download..." (sidebar and update banner) and `python cli.py verify <file>` check a
  file's SHA-256 against the checksums published with the release.
- **Hardening.** Stricter scanner target validation, bounded concurrency and output, safer redirect handling in the
  web audit, strict-typed settings, cleaner temp-file handling, private capture folders, and anonymization on every
  export by default (now also tokens, e-mail addresses, webhook URLs and user names in paths).

### Downloads

| File | For |
|---|---|
| `NetGit-Setup-v4.0.0.exe` | Windows installer (upgrades earlier versions in place) |
| `netgit.exe` | Windows portable |
| `netgit-linux-x86_64` | Linux x86-64 (`chmod +x`, then run; `sudo` for the privileged checks) |
| `SHA256SUMS.txt` | SHA-256 of the three files above |

### Before you run it

The executables are **not code-signed**, so Windows SmartScreen or antivirus software may warn. Check the SHA-256
first (values are also listed below): `Get-FileHash .\netgit.exe -Algorithm SHA256` on Windows or
`sha256sum netgit-linux-x86_64` on Linux, or use **Verify a download...** inside NetGit. When it matches,
SmartScreen's **More info > Run anyway** is safe. If it does not match, delete the file and download it again.
