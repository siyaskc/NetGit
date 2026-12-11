<div align="center">
  <img src="./assets/banner.svg" width="100%" alt="NetGit banner"/>
</div>

<div align="center">
  <a href="https://github.com/siyaskc/NetGit/releases"><img src="https://img.shields.io/badge/Release-v5.2.5-0F172A?style=for-the-badge&labelColor=0F172A&logo=github&logoColor=22D3EE" alt="Release v5.2.5"/></a>
  <a href="https://net-git.pages.dev"><img src="https://img.shields.io/badge/Website-net--git.pages.dev-0F172A?style=for-the-badge&labelColor=0F172A&logo=cloudflarepages&logoColor=22D3EE" alt="Website"/></a>
  <img src="https://img.shields.io/badge/Mode-Linux_CLI_%C2%B7_Read--Only-0F172A?style=for-the-badge&labelColor=0F172A&logo=linux&logoColor=22D3EE" alt="Linux CLI Read-Only"/>
  <img src="https://img.shields.io/badge/Python-3.11%2B-0F172A?style=for-the-badge&labelColor=0F172A&logo=python&logoColor=22D3EE" alt="Python 3.11+"/>
</div>

<br/>

<div align="center">

# NetGit CLI (`siyaskc/NetGit`)

**Strictly Read-Only Linux Command-Line Diagnostics, Topology, Watch Telemetry & Endpoint Posture CLI**

[Overview](#overview) • [Linux Installation](#linux-command-line-installation) • [Startup Banner](#startup-banner-01-digits--block-lettering) • [Interactive Menu & Subcommands](#interactive-19--aq-menu--subcommands) • [Highlighted Tables](#highlighted-tabular-output) • [Privacy & Scope](#privacy-anonymization--strict-read-only-scope) • [Tests & Desktop Info](#tests-build--desktop-details)

</div>

---

## Overview

**NetGit CLI** (`v5.2.5`) is the terminal-first, strictly **read-only** command-line experience of **NetGit** (`siyaskc/NetGit`, `NetGit-CLI`), built for **Linux** terminals (Kali Linux, Ubuntu, Debian, and headless/SSH sessions) as well as Windows. Implemented across [`core/cli_app.py`](core/cli_app.py), [`core/cli_ui.py`](core/cli_ui.py), and [`cli.py`](cli.py), it runs network diagnostics, topology/device inspection, live latency/jitter/throughput sampling, endpoint security checks, report exports, report diffs, and `SHA-256` file verification directly in the terminal—without requiring a desktop GUI or browser.

| Capability | What It Provides | Mode & Safety |
| :--- | :--- | :--- |
| **Startup Banner** | `0`/`1` binary digits + `NETGIT` block lettering with version, platform, privilege, privacy mode, host, OS & IP | Auto Unicode/ASCII fallback; `NO_COLOR`, `--no-color`, `--color` & `--width` |
| **Interactive Menu** | `[1]`–`[9]` capabilities and `[A]`–`[Q]` quick presets/actions (`[1..11]` / `[A..E]` modules & layers) | Supports both interactive menus and direct CLI subcommands |
| **Diagnostics & Scan** | Full, preset (`it`, `network`, `topology`, `security`, `all`), module, and L1–L7 layer scans + root-cause verdict | Read-only probes; LAN/port sweep requires explicit authorization |
| **Topology & Device Info** | `classify_device` host role, network path diagram, ARP/neighbor table, routes & 5-hop trace | Anonymizable (`--no-anonymize` opt-out); flags duplicate MACs |
| **Watch Telemetry** | Live/sampled latency (`min`/`avg`/`max` ms), jitter, packet loss %, drop count & passive RX/TX `Mbps` | Read-only `WatchMonitor` sampling (`/proc/net/dev` on Linux) |
| **Endpoint Security** | Runs `EndpointJob` suite (66 Linux / 65 Windows checks), parses saved `EndpointReport_*.html`, or runs local posture checks | Strictly read-only inspection & proof excerpts; no fix commands |
| **Reports & Verification** | `.txt`, `.json`, `.html`, `.pdf` exports, JSON report comparison (`compare`) & `SHA-256` verification (`verify`) | **Anonymized by default**; **zero fixing/remediation commands** |

---

## Linux Command-Line Installation

### 1. Clone & Run from Source on Linux

The CLI diagnostic, topology, telemetry, and verification engines use only the Python standard library (`Python 3.11+` recommended).

```bash
git clone https://github.com/siyaskc/NetGit.git
cd NetGit
python3 --version
python3 cli.py
```

- Launch interactive CLI via `app.py` too:
  ```bash
  python3 app.py --cli
  ```
- Optional packages (only needed for `.pdf` CLI export via `reportlab` or the desktop WebView UI):
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  pip install -r requirements.txt
  ```
- Elevated root privileges (`sudo python3 cli.py`) allow full OS-level inspection (the 66-check `EndpointCheck_Linux.py` suite, kernel journal IP conflict logs, and restricted ICMP/packet capture tools). Without root, NetGit degrades cleanly and falls back to its unprivileged read-only posture summary.

### 2. Standalone Linux Binary & SHA-256 Verification

Download `netgit-linux-x86_64` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/siyaskc/NetGit/releases/latest), verify integrity first, and launch in CLI mode:

```bash
# Verify checksum with Linux sha256sum
sha256sum netgit-linux-x86_64
sha256sum -c SHA256SUMS.txt --ignore-missing

# Or verify using NetGit CLI directly (compares against GitHub release checksums or --sha256)
python3 cli.py verify ./netgit-linux-x86_64

# Make executable and start the Linux-ready CLI
chmod +x ./netgit-linux-x86_64
./netgit-linux-x86_64 --cli
```

<details>
<summary><strong>Windows &amp; Desktop WebView UI Launch Notes</strong></summary>

On Windows 10/11 (64-bit), download `NetGit-Setup-v5.2.5.exe` or `netgit.exe` from Releases, verify its `SHA-256` checksum, and run:

```powershell
Get-FileHash .\netgit.exe -Algorithm SHA256
python cli.py verify .\netgit.exe
python cli.py
```

To launch the desktop WebView interface (or automatic local browser fallback on Linux):

```bash
python3 app.py
python3 app.py --browser
python3 app.py --self-test
```

</details>

---

## Startup Banner (`0`/`1` Digits & Block Lettering)

At startup (unless `--no-banner` is passed on a subcommand), [`render_banner`](core/cli_ui.py) renders a framed `76–80` column header sized for standard Linux terminals, pairing the ASCII binary encoding of `"NetGit"` (`01001110 01100101 01110100 01000111 01101001 01110100`) and `01`/`10` margins with `NETGIT` block letters:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│      01001110 01100101 01110100 01000111 01101001 01110100  [v5.2.5]       │
│          01  ███╗   ██╗███████╗████████╗ ██████╗ ██╗████████╗  10          │
│          10  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝ ██║╚══██╔══╝  01          │
│          01  ██╔██╗ ██║█████╗     ██║   ██║  ███╗██║   ██║     10          │
│          10  ██║╚██╗██║██╔══╝     ██║   ██║   ██║██║   ██║     01          │
│          01  ██║ ╚████║███████╗   ██║   ╚██████╔╝██║   ██║     10          │
│          10  ╚═╝  ╚═══╝╚══════╝   ╚═╝    ╚═════╝ ╚═╝   ╚═╝     01          │
│      0101  Read-Only Network Diagnostics & Security Posture CLI  1010      │
├────────────────────────────────────────────────────────────────────────────┤
│ Ver: v5.2.5 | Platform: Linux | Priv: NOT ROOT | Mode: ANONYMIZED          │
│ Host: <HOST-1>  |  OS: Kali GNU/Linux Rolling                              │
│ Interface: eth0  |  Local IP: <IP-REDACTED>                                │
└────────────────────────────────────────────────────────────────────────────┘
```

<details>
<summary><strong>Banner Modes, Color Controls &amp; ASCII Fallback</strong></summary>

- **Unicode / ASCII Adaptation:** Uses Unicode box/block characters (`┌─│█`) on UTF-8 terminals and automatically switches to plain ASCII (`+-|#`) with `0`/`1` digits when `supports_unicode(stream)` detects a non-UTF-8 encoding.
- **Color Control:** Automatically enables Electric Violet / Cyan / Severity ANSI colors on interactive TTYs (`should_use_color`). Honors `NO_COLOR`, `FORCE_COLOR`, `TERM=dumb`, `--no-color`, and `--color`.
- **Sizing & Visibility:** `--width N` overrides terminal width (`74`–`120` columns); `--no-banner` omits the banner on direct subcommands.

</details>

---

## Interactive `[1..9]` / `[A..Q]` Menu & Subcommands

Running `python3 cli.py` (or `python3 cli.py menu` / `-i`) opens the interactive menu with numbered capabilities and lettered quick actions:

| Option | Category | Action |
| :---: | :--- | :--- |
| **`1`** | Capability | **Diagnostics & Preset Scan** — choose presets (`1..5` / `A..E`) or custom picker (`6`) |
| **`2`** | Capability | **Module & Layer Selector** — toggle modules `1..11`, load presets `A..E`, run layer `L1..L5`, set targets `T` |
| **`3`** | Capability | **Topology & Host/Device Info** — device classification, diagram, ARP/neighbors, routes & 5-hop trace |
| **`4`** | Capability | **Watch Telemetry** — sample targets for latency, jitter, packet loss %, drops & RX/TX `Mbps` |
| **`5`** | Capability | **Endpoint Security Posture** — run `EndpointCheck` suite (`1`), local posture (`2`), or HTML parser (`3`) |
| **`6`** | Capability | **Generate & Export Report** — view report (`1`) or save `.txt` (`2`), `.json` (`3`), `.html` (`4`), `.pdf` (`5`) |
| **`7`** | Capability | **Compare Two JSON Reports** — diff baseline vs target NetGit JSON reports |
| **`8`** | Capability | **Verify File Checksum (SHA-256)** — verify against GitHub release checksums or a pasted digest |
| **`9`** | Capability | **Extended Inspection Tools** — Nmap (`1`), Wireshark/TShark (`2`), Active External Peers (`3`), Release Check (`4`) |
| **`A`–`E`** | Quick Scan | Run `IT Support` (`A`), `Network Engineer` (`B`), `Topology & Path` (`C`), `Security Audit` (`D`), or `Select All` (`E`) |
| **`R`** | Action | Re-display the latest scan report tables from the current session |
| **`T`** | Action | Toggle default anonymization (`ON` / `OFF`) across views and exports |
| **`H`** | Action | Display the built-in CLI subcommand & option reference table |
| **`Q` / `0`** | Action | Exit NetGit CLI cleanly |

<details>
<summary><strong>Direct CLI Subcommands &amp; Usage Examples</strong></summary>

```bash
# Diagnostic scans (by preset, module keys, or L1-L7 layers)
python3 cli.py scan --preset it
python3 cli.py scan --preset network
python3 cli.py scan --preset all --authorize-sweep
python3 cli.py scan --modules physical,ip,dns,tls --tls-target example.com:443
python3 cli.py scan --layers L3,L7 --smb-host fileserver01 --rdp-host 192.168.1.20
python3 cli.py modules

# Topology, watch telemetry & endpoint posture
python3 cli.py topology --refresh
python3 cli.py watch --targets 192.168.1.1,1.1.1.1,8.8.8.8 --samples 10 --interval 0.5
python3 cli.py endpoint --posture
python3 cli.py endpoint --suite --label "Kali-Workstation"
python3 cli.py endpoint --report-html ./EndpointReport_host.html

# Report generation, comparison & verification
python3 cli.py report --preset network --save netgit-report.json
python3 cli.py report --save netgit-report.html
python3 cli.py --save raw-report.json --no-anonymize
python3 cli.py compare baseline.json current.json
python3 cli.py verify ./netgit-linux-x86_64
python3 cli.py verify ./netgit-linux-x86_64 --sha256 <64-hex-digest>

# Extended read-only inspection tools & direct menu execution
python3 cli.py peers
python3 cli.py nmap
python3 cli.py nmap --target 192.168.1.0/24 --profile discovery --authorize
python3 cli.py wireshark --pcap ./capture.pcap --filter dns
python3 cli.py update
python3 cli.py --choice 3
```

</details>

<details>
<summary><strong>Diagnostic Modules (1–11) &amp; Presets Reference</strong></summary>

| # | Key | Group | Label | Coverage |
| :---: | :--- | :--- | :--- | :--- |
| `1` | `physical` | IT Support | Physical, Adapter & Wi-Fi | `adapter`, `link_speed`, `mac_random`, `wifi` |
| `2` | `ip` | IT Support | IP, DHCP & Gateway | `apipa`, `ip_config`, `ip_conflict`, `gateway`, `internet`, `ipv6`, `ports` |
| `3` | `dns` | IT Support | DNS, Proxy & Hosts | `dns`, `hosts`, `proxy`, `vpn` |
| `4` | `services` | IT Support | System Services & Time Sync (Linux) | `firewall`, `services`, `uptime`, `ntp` |
| `5` | `path` | Networking | Path-MTU & Hop Trace | `mtu`, `tracert` |
| `6` | `latency` | Networking | Live Latency & Jitter | `latency` stage |
| `7` | `vlan` | Topology | VLAN & MAC Conflict Check | `mac_random`, `arp`, `vlan`, `ip_conflict` |
| `8` | `topology` | Topology | Local Topology & Neighbor Map | `gateway`, `arp`, `tracert` + `topology` stage |
| `9` | `sweep` | Security | Built-in Port & LAN Sweep | `sweep` stage (requires explicit authorization) |
| `10` | `tls` | Security | SSL/TLS Certificate & DPI Inspection | `tls` stage |
| `11` | `audit` | Security | HTTP/DNS Security & Firewall Audit | `firewall`, `ports` + `audit` stage |

- **Presets:** `it` (`A`), `network` (`B`), `topology` (`C`), `security` (`D`), `all` (`E`).
- **Layer aliases (`--layers`):** `LINK` / `L1` / `L2`, `IP` / `L3`, `OS` / `L4`, `APP` / `L7`, `SEC` / `SECURITY`.

</details>

---

## Highlighted Tabular Output

Every CLI view formats findings into wrapped, terminal-width-aware tables so urgent items stand out immediately:

1. **Spotlight First:** `HIGH-PRIORITY & CRITICAL FINDINGS SPOTLIGHT` sorts `CRITICAL` and `HIGH` items to the top before the full layer matrix.
2. **Dual Visual & Plain-Text Markers:**
   - `CRITICAL` / `FAIL` / `MISMATCH` rows render with `>>> CRIT`, double borders (`║` or `!` in ASCII), and bold red ANSI highlighting.
   - `HIGH` / `WARN` rows render with `>>  HIGH`, heavy borders (`┃` or `*` in ASCII), and bold yellow ANSI highlighting.
   - `MEDIUM` rows use `>   MED`; healthy/informational rows remain visually calm (`OK`, `INFO`, `SKIP`).
3. **Structured Views Across All Capabilities:**
   - **Scan:** Overview panel, Headline Metrics & Domain Health Scores (`IT Support`, `Networking`, `Topology`, `Security`), Spotlight table, Observed Root-Cause Summary, Full Diagnostic Matrix, and Observed Evidence Details.
   - **Topology:** Host/Device Classification panel, ASCII/Unicode Network Path Diagram, ARP & Neighbor Table (flagging duplicate MACs), and Routes & 5-Hop Path Summary.
   - **Watch Telemetry:** Target Loss/Latency/Jitter table (`Loss%`, `Drops`, `Min`, `Avg`, `Max`, `Jit`) and Throughput & Watch Verdict panel (`Download Rate`, `Upload Rate`, `Peak Down Rate`, `Adapter Link Speed`).
   - **Endpoint Security:** Device & Severity Breakdown (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), High-Priority Findings table, All Evaluated Controls, Read-Only Evidence/PoC excerpts, and Controls Not Checked.

---

## Privacy, Anonymization & Strictly Read-Only Scope

### Anonymized by Default (`--no-anonymize` Opt-Out)
- All CLI reports, topology outputs, endpoint summaries, peer listings, and exports (`.txt`, `.json`, `.html`, `.pdf`) mask sensitive values by default using `ReportAnonymizer` and `collect_secrets` (private/public IPs except well-known public DNS such as `1.1.1.1`/`8.8.8.8`, MAC addresses, hostnames, usernames, domains, SSIDs, proxy/server names, tokens, emails, and user home paths).
- Passing `--no-anonymize` (or toggling `[T]` in interactive mode) outputs raw local values. On Linux/POSIX systems, un-anonymized exported files are written with strict `0600` (owner-only) permissions.

### Strictly Read-Only — Zero Fixing or Remediation Commands
- **NetGit CLI never modifies system configuration and never prints fixing commands, remediation commands, or step-by-step repair instructions.**
- [`strip_remediation`](core/export.py) and `include_remediation=False` remove `fix_command`, `recommendation`, `steps`, install commands, and remediation advice from terminal output and all CLI-saved `.txt`, `.json`, `.html`, and `.pdf` reports (including `EndpointCheck` `Fix` columns).
- Active network sweeps (`sweep`, `nmap`) and packet captures (`wireshark`) are disabled by default and require explicit target authorization flags/prompts before running.

---

## Tests, Build & Desktop Details

```bash
python3 -m unittest -v
python3 -m pytest -v
```

<details>
<summary><strong>Repository Layout, Packaging, Connectors &amp; Licensing Details</strong></summary>

- **Entry points:** [`cli.py`](cli.py) (CLI entry point), [`app.py`](app.py) (desktop UI + `--cli`, `--browser`, `--self-test`), [`build.py`](build.py) (PyInstaller packaging & `SHA256SUMS.txt` generation).
- **CLI modules:** [`core/cli_app.py`](core/cli_app.py) (session, subcommands, interactive menus, posture checks), [`core/cli_ui.py`](core/cli_ui.py) (binary banner, ANSI theme, wrapped/highlighted tables).
- **Diagnostics & Engines:** [`core/`](core/) (checks, topology, watch, endpoint runner, export, anonymization, comparison, SHA-256 updater, encrypted connectors) and [`engine/`](engine/) (root-cause analyzer, LAN/port sweep, TLS/DPI audit, HTTP/DNS integrity, Nmap & TShark wrappers).
- **Tests:** [`tests/test_cli.py`](tests/test_cli.py) covers the `0`/`1` binary banner, ASCII fallback, `[1..9]`/`[A..Q]` menu selection, scan presets/modules/layers, topology, watch throughput, endpoint posture/HTML/suite, anonymized reports, report comparison, `SHA-256` verification, tabular `CRITICAL`/`HIGH` highlighting, and the strict absence of fixing commands.

**Optional Supabase Connector Schema** (used only by desktop/API connectors when configured by the user):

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

**License & Notices:** Proprietary ([`LICENSE_AND_PRIVACY.txt`](LICENSE_AND_PRIVACY.txt)); desktop interface uses `pywebview` (BSD-3-Clause) and GTK 3 / WebKit2GTK (LGPL) — see [`THIRD_PARTY_NOTICES.txt`](THIRD_PARTY_NOTICES.txt) and [`licenses/`](licenses/).

</details>
