<img src="https://capsule-render.vercel.app/api?type=waving&height=200&color=0:0057FF,55:00B3FF,100:39FF14&text=NetGit&fontColor=050B1F&fontSize=64&fontAlignY=38&animation=fadeIn&desc=From%20%22it%27s%20the%20Wi-Fi%22%20to%20an%20actual%20root%20cause&descColor=050B1F&descSize=19&descAlignY=60" width="100%" alt="Gradient wave header for NetGit"/>

<img align="right" src="./assets/readme-hero.svg" width="340" alt="Electric blue and neon green diagnostic HUD with a Layer 1 to 7 status stack and a 360 degree ring gauge"/>

# NetGit

### Your network is acting up. NetGit already knows why.

**Network Diagnostic & AI Troubleshooting Advisor** for IT support engineers, on Windows and Linux.
NetGit is read-only: it never changes system settings. Fix commands are shown for you to review and copy.

- 🩺 **Read-only by design:** it diagnoses, then hands you the fix command to review. It never changes a setting
- 🧠 **Offline AI engine:** ordered causal rules pick the root cause and hide the symptoms it already explains
- 📡 **360° scan:** 23 core checks from Layer 1 to Layer 7, plus Nmap and Wireshark pages when you need them
- 🔐 **Verify before you run:** SHA-256 checks built into the app and the CLI

![Version](https://img.shields.io/badge/VERSION-v4.0.0-0057FF?style=for-the-badge)
![Windows](https://img.shields.io/badge/Windows_10%2F11-00B3FF?style=for-the-badge&logo=windows&logoColor=white)
![Linux](https://img.shields.io/badge/Linux_x86--64-39FF14?style=for-the-badge&logo=linux&logoColor=black)
![Python](https://img.shields.io/badge/Python_3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![CustomTkinter](https://img.shields.io/badge/CustomTkinter-0057FF?style=for-the-badge)
![Nmap](https://img.shields.io/badge/Nmap-4682B4?style=for-the-badge)
![Wireshark](https://img.shields.io/badge/Wireshark-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![PyInstaller](https://img.shields.io/badge/PyInstaller-39FF14?style=for-the-badge&logoColor=black)
![License](https://img.shields.io/badge/LICENSE-Proprietary-050B1F?style=for-the-badge)

<br clear="all"/>

<div align="center">
<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=21&duration=3000&pause=900&color=39FF14&background=050B1F&center=true&vCenter=true&width=760&height=56&lines=Diagnose+Layer+1+to+7+in+one+scan;Read-only.+Offline-first.+Zero+telemetry;Root+cause+first%2C+fix+command+second;Verify+every+download+with+SHA-256" alt="Animated typing text for NetGit"/>
</div>

---

## 🧭 How NetGit Thinks

One scan runs only the modules you tick, collects structured facts from the local machine, and hands them to a rules engine that works from the lowest layer up.

```mermaid
%%{init: {'theme':'base','themeVariables':{'primaryColor':'#0a1a42','primaryTextColor':'#E6F2FF','primaryBorderColor':'#00B3FF','lineColor':'#39FF14','tertiaryColor':'#050B1F','edgeLabelBackground':'#050B1F','fontFamily':'monospace'}}}%%
flowchart TB
    ENG(["👤 IT engineer"]) --> UI["🖥️ Desktop app or CLI<br/>app.py · cli.py"]
    UI --> SCAN["🧭 Scanner<br/>ticked modules or preset"]
    SCAN --> RUN["⚙️ Runner · read-only<br/>all OS calls in one place"]

    RUN --> L12["📡 L1/L2<br/>adapter, duplex, ARP, VLAN, Wi-Fi"]
    RUN --> L3["📡 L3<br/>DHCP, gateway, MTU, 5-hop trace, IPv6"]
    RUN --> L4["📡 L4 / OS<br/>firewall, services, outbound ports, reboot"]
    RUN --> L7["📡 L7<br/>DNS vs raw IP, hosts, NTP, proxy, VPN"]
    L12 --> REP["📋 ScanReport<br/>structured facts"]
    L3 --> REP
    L4 --> REP
    L7 --> REP

    REP --> AI["🧠 Offline AI engine<br/>ordered causal rules"]
    AI --> DX["🎯 Root cause + prioritized steps<br/>explained symptoms are hidden"]
    DX --> FIX["📎 Copy Fix Command<br/>shown for review, never run"]
    DX --> OUT["📤 Reports<br/>PDF · HTML · TXT · JSON<br/>anonymized by default"]

    UI -.-> TOOLS["🛠️ Optional tools<br/>Nmap · TShark · AbuseIPDB · VirusTotal"]
    UI -.-> WATCH["📈 Watch Mode · Compare PCs"]

    classDef blue fill:#0057FF,stroke:#E6F2FF,color:#ffffff,stroke-width:2px;
    classDef cyan fill:#00B3FF,stroke:#050B1F,color:#050B1F,stroke-width:2px;
    classDef green fill:#39FF14,stroke:#050B1F,color:#050B1F,stroke-width:2px;
    classDef dark fill:#0a1a42,stroke:#00B3FF,color:#E6F2FF,stroke-width:2px;
    class ENG,UI blue;
    class SCAN,RUN,REP cyan;
    class AI,DX,FIX,OUT green;
    class L12,L3,L4,L7,TOOLS,WATCH dark;
```

**Where to look in the code:** `core/runner.py` is the only place that talks to the OS, `core/checks/` holds the telemetry checks, and `engine/rules.py` holds the causal rules. Each rule can carry a `fix_command` and declares which downstream symptoms it explains, so the report shows one root cause instead of a pile of alerts.

---

## Install

**Windows 10/11 (64-bit)**

1. Download `NetGit-Setup-v4.0.0.exe` from [Releases](https://github.com/siyaskc/NetGit/releases/latest)
   (or the portable `netgit.exe`).
2. Run it, read the License Agreement and Privacy Policy, and choose **I accept the agreement**.
3. Start NetGit from the Start Menu or Desktop shortcut and approve the Windows administrator (UAC) prompt.

Installing 4.0.0 over an earlier version upgrades it in place. Uninstall from Settings > Apps.

**Linux (x86-64, desktop with Tk)**

```bash
chmod +x netgit-linux-x86_64
sudo ./netgit-linux-x86_64        # root lets the ARP, firewall and capture checks see everything
```

It also runs unprivileged with fewer checks. Config is kept in `~/.config/NetGit` (mode 0700/0600).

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

Command line:

```powershell
python cli.py                  # the 23 core checks
python cli.py --save netgit-report-office.json      # anonymized by default
python cli.py --save raw.json --no-anonymize          # real names and addresses (file readable by you only on Linux)
python cli.py --smb-host fileserver01 --rdp-host 192.168.1.20
python cli.py verify netgit.exe                        # check a download against the release checksums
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
python build.py --installer  # also Output\NetGit-Setup-v4.0.0.exe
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
python -m tests.ui_smoke        # drives the window against a simulated network
python -m tests.windows_smoke   # real scan; Windows only
xvfb-run -a python -m tests.ui_smoke   # Linux, headless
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
ui/             CustomTkinter interface (light theme)
tests/          simulated-network scenarios and Windows smoke tests
```

## License

Proprietary. See [LICENSE_AND_PRIVACY.txt](LICENSE_AND_PRIVACY.txt).

---

## 📊 Repo Vibes

<div align="center">

<img src="https://github-readme-stats.vercel.app/api/pin/?username=siyaskc&repo=NetGit&title_color=0057FF&text_color=E6F2FF&icon_color=39FF14&bg_color=050B1F&border_color=0057FF" alt="Repository card for NetGit"/>
<img src="https://github-readme-stats.vercel.app/api/top-langs/?username=siyaskc&layout=compact&langs_count=6&title_color=0057FF&text_color=E6F2FF&bg_color=050B1F&border_color=0057FF" alt="Top languages card"/>

![Last commit](https://img.shields.io/github/last-commit/siyaskc/NetGit?style=for-the-badge&color=0057FF&labelColor=050B1F)
![Repo size](https://img.shields.io/github/repo-size/siyaskc/NetGit?style=for-the-badge&color=39FF14&labelColor=050B1F)
![Top language](https://img.shields.io/github/languages/top/siyaskc/NetGit?style=for-the-badge&color=0057FF&labelColor=050B1F)

</div>

Made by [Siyas](https://github.com/siyaskc) · [Portfolio](https://siyas.vercel.app/) · [NetGit website](https://net-git.pages.dev)

<img src="https://capsule-render.vercel.app/api?type=waving&section=footer&height=120&color=0:39FF14,50:00B3FF,100:0057FF" width="100%" alt="Gradient wave footer"/>
