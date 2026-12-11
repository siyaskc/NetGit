<div align="center">
  <img src="./assets/banner.svg" width="100%" alt="NetGit banner"/>
</div>

<div align="center">
  <a href="https://github.com/siyaskc/NetGit/releases"><img src="https://img.shields.io/badge/Releases-latest-0F172A?style=for-the-badge&labelColor=0F172A&logo=github&logoColor=22D3EE" alt="Releases"/></a>
  <a href="https://net-git.pages.dev"><img src="https://img.shields.io/badge/Website-net--git.pages.dev-0F172A?style=for-the-badge&labelColor=0F172A&logo=cloudflarepages&logoColor=22D3EE" alt="Website"/></a>
  <img src="https://img.shields.io/badge/Stack-Python_·_pywebview_·_Nmap_·_TShark-0F172A?style=for-the-badge&labelColor=0F172A&logo=python&logoColor=22D3EE" alt="Tech stack"/>
  <img src="https://img.shields.io/badge/License-Proprietary-0F172A?style=for-the-badge&labelColor=0F172A" alt="License"/>
</div>

<img align="right" src="./assets/readme-hero.svg" width="300" alt="Minimal diagram of Layer 1 to 7 checks feeding a scan ring and a root cause card with a copy fix button"/>

**Network Diagnostic & AI Troubleshooting Advisor** for IT support engineers, on Windows and Linux.
NetGit is read-only: it never changes system settings. Fix commands are shown for you to review and copy.

<br clear="all"/>

---

<h2 align="center">Features</h2>

- **Read-only by design:** it diagnoses, then hands you the fix command to review. It never changes a setting
- **Offline AI engine:** ordered causal rules pick the root cause and hide the symptoms it already explains
- **360° scan:** 23 core checks from Layer 1 to Layer 7, plus Nmap and Wireshark pages when you need them
- **Verify before you run:** SHA-256 checks built into the app and the CLI

<h2 align="center">Architecture</h2>

One scan runs only the modules you tick, collects structured facts from the local machine, and lets a rules engine work from the lowest layer up.

```mermaid
%%{init: {'theme':'base','themeVariables':{'primaryColor':'#0f172a','primaryTextColor':'#e5e7eb','primaryBorderColor':'#22d3ee','secondaryColor':'#0f172a','tertiaryColor':'#0b1220','lineColor':'#64748b','edgeLabelBackground':'#0b1220','clusterBkg':'#0b1220','clusterBorder':'#1f2937','fontFamily':'monospace'}}}%%
flowchart TB
    A["Layer 1-2<br/>link · Wi-Fi · ARP"] --> E
    B["Layer 3-4<br/>DHCP · gateway · ports"] --> E
    C["Layer 5-7<br/>DNS · TLS · proxy"] --> E
    E["Offline AI root-cause engine<br/>ordered causal rules"] --> F["CLI fix command<br/>review and copy"]
    E --> R["Reports<br/>anonymised export"]
    classDef core fill:#0f172a,stroke:#22d3ee,stroke-width:2px,color:#e5e7eb;
    classDef edge fill:#0b1220,stroke:#334155,stroke-width:1.5px,color:#cbd5e1;
    class E core;
    class A,B,C,F,R edge;
```

---

<br/>

<h2 align="center">Setup & Usage</h2>

## Install

**Windows 10/11 (64-bit)**

1. Download `NetGit-Setup-v5.2.5.exe` from [Releases](https://github.com/siyaskc/NetGit/releases/latest)
   (or the portable `netgit.exe`).
2. Run it, read the License Agreement and Privacy Policy, and choose **I accept the agreement**.
3. Start NetGit from the Start Menu or Desktop shortcut and approve the Windows administrator (UAC) prompt.

Installing 5.2.5 over an earlier version upgrades it in place. Uninstall from Settings > Apps.

**Linux (x86-64, desktop; WebKit2GTK / GTK 3 or automatic local browser fallback)**

```bash
chmod +x netgit-linux-x86_64
./netgit-linux-x86_64             # opens native WebKit window, or auto-opens local browser UI
sudo ./netgit-linux-x86_64        # root lets the ARP, firewall and capture checks see everything
```

`netgit-linux-x86_64` works out-of-the-box even on systems without `WebKit2GTK` or Qt (such as fresh Kali Linux): if desktop WebView bindings are missing, NetGit automatically starts its token-protected loopback UI and opens it in your default browser (or pass `--browser` / `NETGIT_BROWSER_UI=1` anytime). Optional native window packages on Debian/Ubuntu/Kali: `sudo apt install -y python3-gi gir1.2-webkit2-4.1`. Config is kept in `~/.config/NetGit` (mode 0700/0600).

**Verify before you run.** The executables are not code-signed, so Windows SmartScreen or antivirus software
may warn about them. Check the download against the published SHA-256 first:

- In NetGit: **Verify a download...** in the sidebar (or the **Verify Download** button on the update banner).
- On the command line: `python cli.py verify <file>`
- By hand: `Get-FileHash .\netgit.exe -Algorithm SHA256` (PowerShell) or `sha256sum netgit-linux-x86_64`, then compare
  with `SHA256SUMS.txt` on the release page.

If it shows **VERIFIED**, SmartScreen's **More info > Run anyway** is safe to choose. If it shows **MISMATCH**,
delete the file and download it again.

## Updates

At startup NetGit asks GitHub whether a newer release exists and shows a banner with a link to it. It never
downloads or installs anything. Clear **Check at startup** in the sidebar to turn this off.

Verifying a download hashes the file on your PC and compares it with the checksums GitHub publishes for the
release (the digest GitHub computed for each file, cross-checked against the checksum list in the release
description; if the two disagree NetGit tells you not to trust the release). You can also paste a SHA-256 value
to compare against, which needs no network at all.

## Features

| Page | What it does |
|---|---|
| Dashboard | Status counts, AI summary and top findings |
| Full 360° Scan | Role-based profiles and modules, AI root-cause banner, collapsible result sections, Copy Fix Command, quick Export |
| Watch Mode | Live ping, loss and jitter graphs with a drop/recovery log |
| Compare PCs | Differences between a problem PC and a working one (JSON reports) |
| Nmap Scanner | Host discovery, service versions, OS and vulnerability scripts; results table and CSV |
| Wireshark / TShark | Timed capture with quick filters, plain-English findings, open or save the .pcap |
| AI Assistant | Offline agent answering from your scan (default, nothing leaves the PC); optional cloud AI with your own key and automatic masking of IPs, MACs, host names, tokens and user paths |
| API Connectors | AbuseIPDB/VirusTotal checks, Slack/Teams alerts, optional Supabase sync |
| Export & Reports | Executive PDF and printable HTML reports, TXT and JSON, anonymized by default |

<br/>

<h2 align="center">Results / Specs</h2>

## Scan profiles

Tick modules on the Full 360° Scan page, or use a preset. Only ticked modules run.

| Module | Covers | IT Support (default) | Network Engineer | Security Audit |
|---|---|:-:|:-:|:-:|
| Physical, Adapter & Wi-Fi | adapter, speed/duplex, MAC randomization, Wi-Fi | ✓ | ✓ | |
| IP, DHCP & Gateway | APIPA, DHCP/subnet, conflicts, gateway, internet, IPv6, outbound ports | ✓ | ✓ | |
| DNS, Proxy & Hosts | DNS vs raw IP, proxy, hosts file, VPN | ✓ | ✓ | ✓ |
| Windows Services & Time Sync | services, firewall profiles, uptime/reboot, NTP | ✓ | ✓ | |
| Path-MTU & Hop Trace | MTU, 5-hop trace | | ✓ | |
| VLAN & MAC Conflict Check | VLAN ID, ARP duplicates, MAC, IP conflicts | | ✓ | |
| Live Latency & Jitter | 15 paced ping samples to gateway and internet | | ✓ | |
| Built-in Port & LAN Sweep | ARP discovery and 12 common ports (asks for authorization) | | | ✓ |
| SSL/TLS Certificate & DPI Inspection | certificate faults and SSL interception | | | ✓ |
| HTTP/DNS Security & Firewall Audit | DNS tampering/hijacking, HTTP rewriting, web headers, firewall, ports | | | ✓ |

**Select All** ticks everything. If the core connectivity tests were left out, NetGit reports
"No issues in scope" and never calls the network healthy. Reports list the modules that ran.

### Checks

- **L1/L2:** adapter and cable, link speed/duplex, MAC randomization, ARP duplicate MACs, VLAN ID, Wi-Fi signal/band
- **L3:** APIPA, DHCP/static and subnet, Event ID 4199 conflicts, gateway ping/jitter, raw internet reachability, MTU, 5-hop trace, IPv6
- **L4/OS:** firewall profiles, critical services, outbound TCP 53/80/443/445/3389, uptime and pending reboot
- **L7:** DNS per server vs raw IP, hosts file, NTP skew, registry proxy, VPN adapters

TCP 445 and 3389 need a target host. On domain-joined PCs, 445 defaults to the internal DNS server.

### NetGit AI Engine

A local, offline expert system: ordered causal rules over structured scan results. It picks the root
cause, hides symptoms that cause already explains, and lists prioritized steps. It does not use a cloud
model, so no diagnostic data leaves the PC for analysis. Checks that could not be measured are never
counted as healthy.

## Nmap Scanner

Needs [Nmap](https://nmap.org/download.html) installed under Program Files (keep Npcap selected).
NetGit does not bundle it. The vulnerability profile runs `-O --script "vuln and not dos"`; it is
intrusive and asks for confirmation. Only scan networks you are authorized to test. Nmap has its own
[license](https://nmap.org/npsl/) with terms that affect commercial products that drive it.

## Wireshark / TShark

Needs [Wireshark](https://www.wireshark.org/download.html) with TShark and Npcap under Program Files.
NetGit captures with `dumpcap` (10, 30 or 60 s, not promiscuous, up to 50 MB) and decodes with `tshark`.
Filters: All Traffic, DNS Errors, DHCP Handshake, ARP/Broadcasts, TCP Retransmissions. Captures are kept
in `%LOCALAPPDATA%\NetGit\captures` (last ten) and may contain sensitive data. Capture only where
you are authorized.

## API Connectors

Everything is off until you set it up. Keys and webhook URLs are saved in `%APPDATA%\NetGit\config.json`,
encrypted with Windows DPAPI (current user). Requests use HTTPS and do not follow redirects.

- **Threat intelligence:** *Check Active Connections* lists public IPs from established TCP connections and
  the neighbor table, asks for confirmation, then queries [AbuseIPDB](https://www.abuseipdb.com/account/api)
  and/or [VirusTotal](https://www.virustotal.com/gui/my-apikey) (20 addresses per run). VirusTotal's public
  API allows 4 lookups a minute and [excludes commercial use](https://docs.virustotal.com/reference/public-vs-premium-api).
- **Alerts:** a Slack incoming webhook, or a Teams *Workflows* webhook (Office 365 connectors are retired).
  Can send automatically when a scan has failed checks.
- **Supabase:** run the setup SQL below (also on the page) once, then save the project URL and the
  publishable or legacy anon key. Secret and `service_role` keys are refused. The policy is insert-only;
  anyone holding the public key can still add rows. Supabase plans to retire legacy anon keys in early 2027.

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

## Built-in security engines

These need no external tools.

- `engine/builtin_scanner.py`: ARP discovery (Windows `SendARP`) and a threaded TCP sweep of ports
  21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 3389 and 8080. Private address ranges only (/22 or smaller);
  blank target means this PC's subnet.
- `engine/tls_audit.py`: expired, self-signed, mismatched and untrusted certificates, and signs of
  firewall or antivirus SSL inspection.
- `engine/http_dns_audit.py`: DNS answer tampering, NXDOMAIN hijacking, transparent DNS redirection,
  plain-HTTP rewriting, and security headers of websites you name.

They are indicators for an engineer to follow up, not a penetration test or compliance audit.

## Run from source

Needs 64-bit Python 3.11 or newer on Windows 10/11 or Linux (with `python3-tk`). On Windows open PowerShell
**as Administrator** in the project folder; on Linux use `sudo` for the privileged checks.

```powershell
git clone https://github.com/siyaskc/NetGit.git
cd NetGit
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

If PowerShell blocks the activation script, run
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned` first.

Command line (Linux-ready, strictly read-only inspection & reporting CLI):

```bash
python cli.py                                  # startup banner + interactive [1-9 / A-Q] menu
./netgit-linux-x86_64 --cli                    # launch CLI from the Linux binary
python cli.py scan --preset network            # diagnostic scan with highlighted severity tables
python cli.py topology                         # host/device classification, routes & ARP map
python cli.py watch --samples 10               # live latency, jitter, loss & throughput telemetry
python cli.py endpoint                         # Endpoint Security suite or read-only posture summary
python cli.py report --save report.json        # anonymized by default (--no-anonymize for raw)
python cli.py compare a.json b.json            # diff two NetGit JSON reports
python cli.py verify netgit-linux-x86_64       # verify SHA-256 against GitHub release checksums
```

Every report export (PDF, HTML, TXT, JSON, the Nmap CSV, cloud-sync rows) masks IP addresses, MACs, host
names, e-mail addresses, tokens and user names in paths unless you switch **Anonymize** off.

## Build the executable and installer

### On GitHub (nothing to install)

1. Open the repository's **Actions** tab and select **Release**.
2. Click **Run workflow**. Leave *Also publish a GitHub Release* **unticked** for a dry run, or tick it to publish.
3. A dry run keeps everything as run **Artifacts** (ZIP files that expire): `windows-installer`,
   `windows-portable`, `linux-binary` and `release-files`, which holds all three programs plus `SHA256SUMS.txt`.

The workflow runs the tests on both systems, builds `netgit.exe`, `NetGit-Setup-v<version>.exe` and
`netgit-linux-x86_64`, installs the setup silently, checks the shortcuts, runs each packaged app's self-test,
writes `SHA256SUMS.txt` for all three files and re-checks it with `sha256sum`. Only the last job, which runs
only when publishing is ticked, has write permission, and only to Releases.

### On your PC

Install [Inno Setup](https://jrsoftware.org/isdl.php) 6.3 or newer, then:

```powershell
pip install -r requirements.txt
python build.py              # dist\netgit.exe
python build.py --installer  # also Output\NetGit-Setup-v5.2.5.exe
python build.py --icon-only  # assets\netgit.ico
```

On Linux (x86-64) `python build.py --linux` builds `dist/netgit-linux-x86_64`.

```powershell
```

Inno Setup's authors ask commercial users to buy a license; see their site before selling NetGit.

### Releasing a new version

Change `__version__` in `core/__init__.py`, the `AppVersion` default in `installer.iss` and the notes in
`RELEASE_NOTES.md`, then run the Release workflow with publishing ticked. It creates the release tag
`v<version>`, which is what the in-app update checker compares against, and refuses to overwrite an
existing one. Never change the installer's `AppId`.

## Tests

```powershell
python -m unittest              # engine and packaging checks
python -m pytest -v             # full unit and pywebview UI/bridge tests
python -m tests.windows_smoke   # real scan; Windows only
```

Both GitHub workflows (**CI** and **Release**) run only when started by hand.

## Security notes

NetGit is read-only and offline-first. Scanner targets are validated (private ranges only for the built-in
sweep, no option-like arguments for Nmap, `shell=False` everywhere), concurrency and run time are bounded,
redirects from audited sites are only followed to public https addresses, and saved settings use strict
types so a hand-edited file cannot switch a consent flag on. Packet captures are raw by nature: they are
stored in a private per-user folder, never uploaded, and deleted when cancelled or failed.

## Layout

```
app.py          desktop application
build.py        icon generator, PyInstaller and installer build
installer.iss   Inno Setup wizard
core/profiles.py          scan modules and presets
core/report_exporter.py   PDF and HTML executive reports
core/updater.py           new-release check and SHA-256 verification of downloads
core/connectors.py        encrypted settings and external integrations
engine/scan_plan.py       turns ticked modules into a scan
engine/nmap_tool.py       Nmap detection, execution and parsing
engine/wireshark_tool.py  packet capture and plain-English analysis
core/           diagnostics, watch mode, export, anonymizer, report comparison
engine/         NetGit AI root-cause reasoning
webui/          pywebview bridge, offline Charcoal/Violet HTML5/CSS3/Vanilla JS UI
tests/          simulated-network scenarios, pywebview UI tests, Windows smoke tests
```

## License

Proprietary. See [LICENSE_AND_PRIVACY.txt](LICENSE_AND_PRIVACY.txt).

## Licensing of the interface

The desktop interface uses **pywebview** (BSD-3-Clause) with bundled local HTML5, CSS3, and Vanilla JS assets, using Microsoft Edge WebView2 on Windows and GTK 3 / WebKit2GTK (LGPL) on Linux. See `THIRD_PARTY_NOTICES.txt` and the `licenses/` folder. NetGit uses zero paid Qt commercial licenses.
