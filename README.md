# NetGit (`v5.2.5`)

**Cross-Platform Network Diagnostics, Topology Discovery, Live Telemetry & Endpoint Security Posture Tool**

NetGit is a standalone, **read-only** security and network diagnostic application for **Windows** and **Linux**. Built for IT support teams, network engineers, and security practitioners, NetGit gathers structured host and network telemetry without modifying system configuration, flags root causes with actionable guidance, and automatically anonymizes sensitive identifiers before exporting reports.

Official releases, checksums, and portal links are available on [**GitHub Releases**](https://github.com/siyaskc/NetGit/releases) and [**net-git.pages.dev**](https://net-git.pages.dev).

---

## Key Capabilities & Benefits

- **Full 360° Network Diagnostics:** Run targeted presets (**IT Support**, **Network Engineer**, **Topology & Path**, **Security Audit**, or custom module picks) across physical links, Wi-Fi, IP/DHCP/gateway reachability, DNS and proxy settings, path MTU and hop traces, firewall profiles and OS services, TLS certificate inspection, HTTP/DNS integrity, and authorized LAN sweeps.
- **Topology & Device Discovery:** Classifies detected host and neighbor roles (workstation, laptop, server, router/gateway, switch, firewall) and inspects route hops, gateway MACs, VLANs, DNS servers, and ARP/neighbor tables.
- **Continuous Network Telemetry:** Tracks live latency, jitter, packet loss, and interface throughput alongside drop and recovery event history to surface intermittent faults quickly.
- **Endpoint Security Posture Auditing:** Executes read-only Windows (`65` checks) and Linux (`66` checks) system hardening audits covering account policies, firewall rules, services, encryption, persistence mechanisms, and exposure risks, categorizing findings by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) with supporting evidence.
- **Executive Reporting with Default Redaction:** Generates executive **PDF**, **HTML**, **TXT**, and **JSON** reports combining clear summaries with structured technical evidence. Hostnames, usernames, IP addresses, MACs, SSIDs, e-mails, and tokens are masked automatically by default unless explicitly opted out.
- **Baseline Comparison & External Security Tools:** Compares reports between healthy and affected hosts, integrates cleanly with separately installed **Nmap** and **Wireshark / TShark** (requiring explicit operator authorization before active scans or captures), verifies release checksums with built-in SHA-256 verification, and offers optional opt-in threat intelligence / alert connectors.

---

## Download & Installation

Verify every downloaded executable against the release `SHA256SUMS.txt` published on [**GitHub Releases**](https://github.com/siyaskc/NetGit/releases) before running it.

### Windows (10 / 11, 64-bit)

1. Download **`NetGit-Setup-v5.2.5.exe`** (installer) or **`netgit.exe`** (portable executable) along with **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/siyaskc/NetGit/releases) or [net-git.pages.dev](https://net-git.pages.dev).
2. *(Optional)* Verify the SHA-256 hash in PowerShell and compare it against `SHA256SUMS.txt`:

   ```powershell
   Get-FileHash .\NetGit-Setup-v5.2.5.exe -Algorithm SHA256
   ```

   *(NetGit also includes a built-in SHA-256 checksum verifier for release files.)*
3. Run the installer or portable executable, accept the License Agreement and Privacy Policy, and approve the Windows Administrator (UAC) prompt so interface, firewall, ARP, and endpoint checks have full read visibility. Installing **5.2.5** over an earlier version upgrades it in place.

> **Windows SmartScreen Note:** Release binaries are not code-signed. Once your download's SHA-256 hash matches `SHA256SUMS.txt`, choosing **More info → Run anyway** is safe.

---

### Linux (Ubuntu / Debian / Kali, x86-64)

1. Download **`netgit-linux-x86_64`** and **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/siyaskc/NetGit/releases) or [net-git.pages.dev](https://net-git.pages.dev).
2. Verify checksum integrity:

   ```bash
   sha256sum --ignore-missing -c SHA256SUMS.txt
   ```

3. Grant execute permissions and launch NetGit:

   ```bash
   chmod +x netgit-linux-x86_64
   ./netgit-linux-x86_64
   ```

   For full access to ARP tables, firewall status, packet capture, and privileged endpoint checks, run with elevated permissions:

   ```bash
   sudo ./netgit-linux-x86_64
   ```

> **Runtime Note:** On systems without GTK/WebKit2 packages installed (such as minimal Kali Linux environments), NetGit opens automatically in your default browser over a token-authenticated loopback session (or pass `./netgit-linux-x86_64 --browser`). To run in a native desktop container on Debian, Ubuntu, or Kali, install:
>
> ```bash
> sudo apt install -y python3-gi gir1.2-webkit2-4.1
> ```

---

## Security & Privacy Practices

- **Read-Only Execution:** NetGit does not alter firewall rules, adapter configurations, or OS settings automatically; active LAN sweeps, Nmap probes, and packet captures require explicit authorization prompts.
- **No Unsolicited Telemetry:** All diagnostics execute locally. Update checks query GitHub Releases only for version metadata (and never auto-download or install binaries), and third-party API integrations stay disabled unless explicitly configured by you.

<details>
<summary>Optional Supabase setup SQL (for opt-in remote report sync)</summary>

```sql
create table public.netgit_reports (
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
```

</details>

---

## Licensing

Proprietary software. See [LICENSE_AND_PRIVACY.txt](LICENSE_AND_PRIVACY.txt) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for license terms, privacy policy, and open-source notices.
