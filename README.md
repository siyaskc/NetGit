<div align="center">
  <img src="./assets/banner.svg" width="100%" alt="NetGit Desktop Application" />
</div>

<div align="center">
  <h1>NetGit <small>v5.2.5</small></h1>
  <p><strong>Cross-Platform Desktop Network Diagnostics, Topology Mapping, Live Watch Telemetry &amp; Endpoint Security</strong> for Windows and Linux.</p>
  <p>
    <a href="https://github.com/siyaskc/NetGit/releases"><img src="https://img.shields.io/badge/Download-v5.2.5-9333EA?style=for-the-badge&logo=github&logoColor=FFFFFF" alt="Download v5.2.5" /></a>
    <a href="https://net-git.pages.dev"><img src="https://img.shields.io/badge/Portal-net--git.pages.dev-1E2026?style=for-the-badge&labelColor=141519&color=8B5CF6" alt="NetGit Portal" /></a>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Linux%20x86--64-1E2026?style=for-the-badge&labelColor=141519&color=6D28D9" alt="Windows and Linux" />
  </p>
</div>

**NetGit** is a standalone desktop troubleshooting and auditing suite built for IT support engineers, network administrators, and security teams on **Windows** and **Linux**.

Diagnostics are **read-only by design** — NetGit inspects connectivity, network topology, performance, and endpoint posture without altering your system configuration, providing clear findings, copyable remediation steps, and privacy-first anonymized reports.

---

## Key Capabilities & Benefits

- **Full 360° Network Diagnostics:** Run targeted presets (**IT Support**, **Network Engineer**, **Topology & Path**, **Security Audit**, or custom module picks) across physical interfaces, Wi-Fi, IP/DHCP/gateway reachability, DNS & proxy configuration, path MTU & hop trace, firewall & OS services, TLS/certificate inspection, HTTP/DNS integrity, and authorized LAN sweeps.
- **Device & Network Topology Mapping:** Automatically identifies detected device roles (Workstation/PC, Laptop, Server, Router/Gateway, Switch, Firewall) and renders a visual structural topology map alongside route hops, gateway MAC, VLAN, DNS, and neighbor tables.
- **Live Watch Board Telemetry:** Track real-time **latency**, **jitter**, packet loss, and **network speed / throughput** across critical hosts with live drop/recovery timelines and alert filters.
- **Dedicated Endpoint Security Audit Window:** Run background endpoint security posture checks across Windows and Linux from a live dedicated window with severity filtering (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), real-time progress logs, Proof of Concept findings, and printable HTML/PDF reports.
- **Executive Reporting with Default Anonymization:** Export clean, UI-styled **PDF**, **HTML**, **TXT**, and **JSON** reports featuring scannable executive summaries and structured technical breakdowns. Hostnames, usernames, IP addresses, MACs, SSIDs, e-mails, and tokens are anonymized by default unless explicitly disabled.
- **Side-by-Side PC Comparison & Troubleshooting Tools:** Compare snapshots between a healthy workstation and an affected machine in **Compare PCs**, inspect host/service discoveries or packet captures using your installed **Nmap** and **Wireshark / TShark** tools, consult the built-in troubleshooting assistant, verify downloads with SHA-256 checksums, and optionally forward alerts or synced summaries via **API Connectors**.

---

## Download & Install

Official releases and checksums are published on [**GitHub Releases**](https://github.com/siyaskc/NetGit/releases) and [**net-git.pages.dev**](https://net-git.pages.dev).

### Windows (10 / 11, 64-bit)

1. Download **`NetGit-Setup-v5.2.5.exe`** (installer) or **`netgit.exe`** (portable executable) along with **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/siyaskc/NetGit/releases) or [net-git.pages.dev](https://net-git.pages.dev).
2. *(Optional)* Verify the download integrity in PowerShell against the published `SHA256SUMS.txt`:

   ```powershell
   Get-FileHash .\NetGit-Setup-v5.2.5.exe -Algorithm SHA256
   ```

   *(You can also check any downloaded release file later inside NetGit via **Verify a download...** in the sidebar.)*
3. Run the installer or executable, review the License Agreement and Privacy Policy, and launch **NetGit**.
4. Approve the Windows Administrator (UAC) prompt when starting NetGit so interface, firewall, ARP, and endpoint checks can read complete diagnostics. Installing **5.2.5** over an earlier version upgrades it in place.

> **Note on Windows SmartScreen:** Release executables are not code-signed. Once your file's SHA-256 matches `SHA256SUMS.txt`, choosing **More info → Run anyway** is safe.

---

### Linux (Ubuntu / Debian / Kali, x86-64)

1. Download **`netgit-linux-x86_64`** and **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/siyaskc/NetGit/releases) or [net-git.pages.dev](https://net-git.pages.dev).
2. Verify the downloaded binary against `SHA256SUMS.txt`:

   ```bash
   sha256sum --ignore-missing -c SHA256SUMS.txt
   ```

3. Make the binary executable and launch NetGit:

   ```bash
   chmod +x netgit-linux-x86_64
   ./netgit-linux-x86_64
   ```

   For full access to ARP tables, firewall status, packet capture, and privileged endpoint security checks, launch with elevated privileges:

   ```bash
   sudo ./netgit-linux-x86_64
   ```

> **Desktop Window vs. Local Browser Fallback:** If GTK/WebKit2 desktop bindings are not present on your system (such as a fresh Kali Linux installation), NetGit launches smoothly in your default browser over a private loopback session automatically — or pass `./netgit-linux-x86_64 --browser` anytime. To use the native desktop window on Debian, Ubuntu, or Kali, install the optional runtime packages:
>
> ```bash
> sudo apt install -y python3-gi gir1.2-webkit2-4.1
> ```

---

## Optional Tools & Integrations

- **Nmap & Wireshark / TShark:** If Nmap or Wireshark/TShark is installed separately on your PC, NetGit detects them automatically to enable guided port/vulnerability scans and timed packet captures with plain-English summaries. Only scan or capture networks you are authorized to test.
- **API Connectors & Alerts (Opt-In):** Threat intelligence lookups (AbuseIPDB / VirusTotal), Slack or Microsoft Teams workflow alerts, and remote report sync are disabled by default and stay off until you explicitly configure your own credentials locally.

<details>
<summary>Optional Supabase setup SQL (for API Connectors cloud sync)</summary>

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

## Privacy & License

- **Local-First & Read-Only:** NetGit runs locally on your machine, never modifies network settings automatically, and anonymizes exported reports by default.
- **Updates & Verification:** At startup NetGit checks GitHub Releases for newer versions without downloading or installing anything automatically (toggle **Check at startup** in the sidebar anytime).
- **License:** Proprietary. See [LICENSE_AND_PRIVACY.txt](LICENSE_AND_PRIVACY.txt) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) for license and open-source notice details.
