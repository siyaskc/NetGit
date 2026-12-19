<div align="center">

# NetGit

**Cross-platform network diagnostics, topology mapping, real-time telemetry, and endpoint security auditing.**

[![Release](https://img.shields.io/badge/Release-v5.2.7-0D1117?style=flat-square&labelColor=161B22&color=0D1117)](https://github.com/siyaskc/NetGit/releases)
[![Platforms](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-0D1117?style=flat-square&labelColor=161B22&color=0D1117)](https://github.com/siyaskc/NetGit/releases)
[![Posture](https://img.shields.io/badge/Diagnostics-Read--Only-0D1117?style=flat-square&labelColor=161B22&color=0D1117)](#security--verification)
[![Portal](https://img.shields.io/badge/Portal-net--git.pages.dev-0D1117?style=flat-square&labelColor=161B22&color=0D1117)](https://net-git.pages.dev)

[Download Latest Release](https://github.com/siyaskc/NetGit/releases) · [Official Portal](https://net-git.pages.dev)

</div>

---

## Overview

**NetGit** (`v5.2.7`) is a cross-platform network diagnostics, topology mapping, real-time telemetry, and endpoint security auditing application for **Windows** and **Linux**. Designed for security analysts, network engineers, and IT operations teams, it performs **read-only** host and network assessments without altering system configuration and masks sensitive identifiers by default prior to report export.

---

## Core Capabilities & Operational Value

| Capability | Operational Scope | Value for Engineers & Analysts |
| :--- | :--- | :--- |
| **Full 360° Network Diagnostics** | Role-based audit profiles across physical links, Wi-Fi, DHCP/gateway reachability, DNS integrity, path MTU, firewall profiles, TLS inspection, and authorized LAN sweeps. | Pinpoints underlying root causes quickly with read-only validation and zero unintended configuration changes. |
| **Device & Topology Visibility** | Host role classification (workstation, laptop, server, router/gateway, switch, firewall), route hops, gateway MACs, VLANs, and neighbor tables. | Delivers immediate situational awareness of local segments, upstream paths, and neighboring endpoints. |
| **Live Watch Telemetry** | Real-time tracking of latency, jitter, packet loss, and interface throughput alongside drop and recovery timelines. | Isolates intermittent connectivity degradation, micro-outages, and bandwidth bottlenecks over time. |
| **Endpoint Security Posture Auditing** | Comprehensive Windows (`65` checks) and Linux (`66` checks) hardening assessments across accounts, services, firewalls, encryption, and persistence vectors. | Surfaces prioritized risk exposure (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) backed by verifiable evidence. |
| **Executive Audit Reporting** | Exportable **PDF**, **HTML**, **XML**, **TXT**, and **JSON** deliverables combining management summaries with structured technical evidence. | Produces audit-ready documentation with automatic redaction of hostnames, usernames, IPs, MACs, SSIDs, e-mails, and secrets. |

Additional capabilities include baseline snapshot comparison between healthy and affected hosts, optional operator-authorized integration with locally installed **Nmap** and **Wireshark / TShark**, built-in **SHA-256** release verification, and opt-in threat intelligence / alerting connectors.

---

## Installation

Always verify release artifacts against **`SHA256SUMS.txt`** from [**GitHub Releases**](https://github.com/siyaskc/NetGit/releases) or [**net-git.pages.dev**](https://net-git.pages.dev) prior to execution.

### Windows (10 / 11, x64)

Download **`NetGit-Setup-v5.2.7.exe`** (installer) or **`netgit.exe`** (portable) along with **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/siyaskc/NetGit/releases), then verify and launch in PowerShell:

```powershell
# Verify checksum against SHA256SUMS.txt
Get-FileHash .\NetGit-Setup-v5.2.7.exe -Algorithm SHA256
Get-FileHash .\netgit.exe -Algorithm SHA256

# Run installer (upgrades earlier versions in place; approve UAC for full visibility)
.\NetGit-Setup-v5.2.7.exe
```

*Release binaries are unsigned; once the computed SHA-256 digest matches `SHA256SUMS.txt`, choosing **More info → Run anyway** on Windows SmartScreen is safe.*

### Linux (Ubuntu / Debian / Kali, x86-64)

Download **`netgit-linux-x86_64`** and **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/siyaskc/NetGit/releases), verify integrity, and execute:

```bash
# Verify checksum integrity
sha256sum --ignore-missing -c SHA256SUMS.txt

# Grant execute permission and launch
chmod +x netgit-linux-x86_64
./netgit-linux-x86_64

# Run elevated for full ARP, firewall, capture, and endpoint posture visibility
sudo ./netgit-linux-x86_64
```

*On minimal Linux distributions without GTK/WebKit2 packages installed, NetGit launches automatically via a token-authenticated local loopback browser session (or pass `--browser`). Optional native runtime dependencies on Debian, Ubuntu, or Kali:*

```bash
sudo apt install -y python3-gi gir1.2-webkit2-4.1
```

---

## Security & Verification

- **Read-Only Posture:** Diagnostics never modify OS, firewall, or adapter configurations; active network sweeps, packet captures, and third-party lookups require explicit operator authorization.
- **Privacy & Redaction:** Sensitive infrastructure and user identifiers are masked automatically in exported deliverables unless explicitly disabled. Built-in release verification validates downloaded files locally against published SHA-256 digests.

<details>
<summary>Optional Remote Sync Schema (Supabase)</summary>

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

Proprietary software. See [LICENSE_AND_PRIVACY.txt](LICENSE_AND_PRIVACY.txt) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
