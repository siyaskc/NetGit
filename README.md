# NetGit

**Windows Network Diagnostic & AI Troubleshooting Advisor** for IT support engineers.
Read-only: NetGit never changes system settings. Fix commands are shown for you to review and copy.

## Status

| Part | State |
|---|---|
| Diagnostic engine (`core/`) | Done |
| NetGit AI Engine (`engine/`) | Done |
| Command-line runner (`cli.py`) | Done |
| Desktop UI (`app.py`, `ui/`) | Done |
| `build.py`, `installer.iss`, icon | Next |

## Run it now (Windows 10/11, Python 3.11+)

Open PowerShell **as Administrator** in the project folder.

Desktop app:

```powershell
pip install -r requirements.txt
python app.py
```

Pages: Dashboard, Full 360° Scan, Watch Mode, Compare PCs, Export & Reports.

Command line:

```powershell
python cli.py
python cli.py --save netgit-report-office.json --anonymize
python cli.py --smb-host fileserver01 --rdp-host 192.168.1.20
```

The engine uses only the Python standard library.

## Checks

- **L1/L2:** adapter and cable, link speed/duplex, MAC randomization, ARP duplicate MACs, VLAN ID, Wi-Fi signal/band
- **L3:** APIPA, DHCP/static and subnet, Event ID 4199 conflicts, gateway ping/jitter, raw internet reachability, MTU, 5-hop trace, IPv6
- **L4/OS:** firewall profiles, critical services, outbound TCP 53/80/443/445/3389
- **L7:** DNS per server vs raw IP, hosts file, NTP skew, registry proxy, VPN adapters

TCP 445 and 3389 need a target host. On domain-joined PCs, 445 defaults to the internal DNS server.

## NetGit AI Engine

A local, offline expert system: ordered causal rules over structured scan results. It picks the
root cause, hides symptoms that the cause already explains, and lists prioritized steps. It does not
call a cloud model, so no diagnostic data leaves the PC for analysis. Checks that could not be
measured are never counted as healthy.

## Layout

```
core/      diagnostics, watch mode, export, anonymizer, report comparison
engine/    NetGit AI root-cause reasoning
ui/        CustomTkinter interface (light theme)
assets/    icons and images
tests/     simulated-network scenarios and a Windows smoke test
```

## Tests

```powershell
python -m unittest
python -m tests.windows_smoke   # real scan; Windows only
python -m tests.ui_smoke        # drives the window against a simulated network
```

The GitHub Actions workflow runs only when started by hand (Actions tab > CI > Run workflow).

## License

See [LICENSE_AND_PRIVACY.txt](LICENSE_AND_PRIVACY.txt).
