## NetGit 5.2.7

**`netdiscover`-driven topology with resolved peer hostnames and prominent local-device highlight, immediate startup scan module and IT Support visibility, interactive bilingual AI Assistant, and Linux `localhost` browser parity.**

### What's new in 5.2.7

- **Topology Hostname Discovery & Self-Device Highlight:** Runs read-only `netdiscover` subnet discovery when available on Linux with seamless fallback to `ip neigh`, `Get-NetNeighbor`, and built-in sweep data; resolves hostnames for discovered peers while honoring Privacy Guard anonymization; and highlights the current machine (`This Device`) prominently in the topology graph and summary rows.
- **Immediate Startup Modules & IT Support Visibility:** Keeps all four scan categories (`IT Support`, `Networking`, `Topology`, `Security` across all 11 modules) expanded and synchronized right on Dashboard and Full 360° Scan so IT Support checks and one-click ticket summaries are immediately accessible.
- **Interactive Bilingual AI Assistant (`EN` / `മലയാളം`):** Feeds live host telemetry, scan status, endpoint posture, and topology peer count into clickable quick-action prompts (`IT Support Ticket Summary`, `Topology Peers`, `Endpoint Security Posture`, diagnosis, and top issues) with responsive English and Malayalam output and stepped thinking feedback.
- **Linux `localhost` Browser Parity:** Ensures loopback browser sessions serve all v5.2.7 startup discovery, module selection, topology discovery, bilingual AI actions, and Endpoint Security posture/XML controls smoothly without a native WebView runtime.

## NetGit 5.2.6

**Faster initial host/IP discovery, confirmed full re-discovery, Windows split-screen snap support, configurable Full 360° Scan checkboxes, and detailed Endpoint Security & XML report inspection.**

### What's new in 5.2.6

- **Immediate Host, Adapter & IP Discovery:** Seeds hostname, active interface, local IP, gateway, DNS, and MTU immediately at startup without blocking UI initialization, and passes live host context to the offline AI Assistant prior to running a scan.
- **Confirmed Refresh From the Start:** Prompts for confirmation before resetting cached discovery state and running a clean end-to-end re-detection of hostname, IP, adapter, and gateway.
- **Windows Split-Screen & Snap Layout:** Lowers window minimum bounds and adapts the top bar, context indicators, and navigation drawer cleanly for half-screen Snap and narrow windows.
- **Configurable Full 360° Scan Dialog & Checkboxes:** Opens a scan configuration dialog from the header `Run Full 360° Scan` action and adds category tick boxes and scan options across both the dialog and Full 360° Scan page.
- **Standard User (`asInvoker`) Windows Launch & On-Demand UAC:** Launches cleanly without a startup UAC prompt for external users while keeping core read-only diagnostics functional, running unprivileged read-only posture checks in Endpoint Security, surfacing privilege hints for raw Nmap/Npcap actions, and providing on-demand **Restart as Administrator** elevation for full elevated audits.
- **Detailed Endpoint Security & XML Support:** Surfaces Endpoint Security severity KPIs, Proof-of-Concept evidence, skipped check reasons, structured `.xml` report generation, and safe DTD-free local `.xml` file inspection across both views and report exports (keeping default anonymization enabled).

## NetGit 5.2.5

**Fixes unstyled pages in Linux local-browser fallback mode so local stylesheets, scripts, and diagnostic bridge calls load reliably over authenticated loopback sessions.**

### What's new in 5.2.5

- **Loopback Browser Asset & Session Handling:** Issues strict same-site loopback session cookies on HTML entry pages, accepts matching token/cookie authentication for bundled local UI assets and events, and preserves strict localhost host verification across all endpoints.
- **Frozen Bundle Asset Resolution:** Resolves bundled HTML, stylesheet, script, and endpoint audit assets consistently across packaged Linux and Windows executables.

## NetGit 5.2.4

**Fixes the Linux C++ ABI / `libwebkit2gtk-4.1.so.0` startup failure (`GLib.GError`) on Kali Linux and newer distributions.**

### What's new in 5.2.4

- **Clean Linux Runtime Packaging:** Excludes incompatible build-runner C++ runtime libraries from frozen Linux binaries so target systems resolve WebKit2GTK against their native system runtime.
- **Host Runtime Preload & Clean Fallback:** Guards frozen Linux launches with a one-shot system `libstdc++.so.6` preload and catches `GLib.GError`, `OSError`, and `RuntimeError` during GUI startup so Linux sessions fall back cleanly to the local browser session without tracebacks.

## NetGit 5.2.3

**Out-of-the-box Linux launch without WebKit2GTK/Qt via automatic session-authenticated local browser fallback.**

### What's new in 5.2.3

- **Automatic Linux Browser Fallback:** When GTK/WebKit2 or Qt bindings are absent or desktop WebView startup fails, NetGit starts an authenticated loopback server on `127.0.0.1` and opens the local session in the default browser.
- **Explicit Browser Mode & Headless Guidance:** Supports `--browser` for direct loopback browser mode and prints clean command-line guidance when no graphical display is available over SSH.

## NetGit 5.2.2

**Electric Violet three-dot branding, unified desktop chrome, live bottom-rail AI assistant mascot, structural pictorial topology, throughput Watch metrics, styled interactive PDF reports, and dedicated Endpoint Security background runner.**

### What's new in 5.2.2

- **NetGit Electric Violet Node Branding & Unified Chrome:** Replaced the sunburst logo with the NetGit connected three-dot node mark (`#9333EA` / `#A855F7` / `#C084FC`) across both desktop header/icons (`core/logo.py`) and offline HTML assets, unified top bar surface colors, and synced Windows 11 native DWM caption bar colors.
- **Interactive Bottom-Navigation Assistant Bot:** Placed the matte charcoal & violet character bot directly at the bottom of the main navigation tabs with `"Hi, I am your assistant. I am your AI assistant."`, proximity cursor glance, animated Hello wave gesture, and click-to-open Chat navigation (honoring reduced-motion flags).
- **Smooth Resizable Navigation Rail & Fast Local Seeding:** Replaced fixed `Wide View` with draggable sidebar resizing, `A−` / `A+` navigation rail controls, window-resize adaptation, and sub-10ms local hostname/OS/IP startup seeding.
- **Structural Pictorial Topology & Watch Throughput Telemetry:** Classifies detected host/neighbor device roles (`Workstation / PC`, `Router / Gateway`, `Server`, `Switch`, `Firewall`), adds an interactive SVG structural network map, and surfaces live `Average Latency`, `Live Jitter`, `Download / Upload Mbps`, and `Active Link / Peak` telemetry on Watch Mode.
- **Interactive UI-Styled PDF Reports & Background Endpoint Security Window:** Redesigned Executive PDF & HTML exports with Matte Charcoal + Electric Violet headers and clickable internal layer navigation links, and integrated the 65-check Windows / 66-check Linux `EndpointCheck` suite running in background with a dedicated results & PoC window.

## NetGit 5.2.1

**Full `5.1.0` feature and module parity restored on the Matte Charcoal-Black & Electric Violet `pywebview` UI.** Read-only by design, 100% offline local HTML5/CSS3/Vanilla JS, default export anonymization preserved.

### What's new in 5.2.1

- **Full Scan & Layer Parity:** Validates `smb_host` and `rdp_host` targets before scanning, groups findings into collapsible Layer sections with per-layer PASS/WARN/FAIL pills, shows live elapsed timing (`0:00`), displays a Local Topology Summary card, and adds one-click quick exports (`PDF`/`HTML`/`TXT`/`JSON`).
- **Topology & Watch Mode Parity:** Adds `Run Topology Scan`, renders both live traceroute hops and routing tables alongside `Gateway MAC`/`VLAN`/`DNS`/`MTU`, honors raw vs. anonymized copy mode, enforces the 6-target watch cap cleanly, marks card badges `STOPPED` on halt, and surfaces drop/recovery transition timelines with `Copy Log`.
- **Compare PCs, AI & Tools Parity:** Uses un-anonymized local scan payloads when comparing PCs while warning on anonymized inputs, restores Cloud AI's `restore_values` option, endpoint-change key guard, and readiness check, adds Nmap NSE script inspection, intrusive/public-target confirmation, and `Copy CSV`, adds Wireshark active-adapter selection, `ws_analysing` state, and `Copy Filter`, and adds two-step Threat Intel peer confirmation, Supabase setup SQL copy, URL-change guards, and OS-specific SHA-256 CLI hints.

## NetGit 5.2.0

**100% free & open-source `pywebview` desktop shell, bundled offline HTML5/CSS3/Vanilla JS, read-only diagnostics.** NetGit never changes system settings and sends nothing unless you explicitly opt in.

### What's new in 5.2.0

- **Pywebview + Local Offline Web UI.** Replaced Qt/PySide6 with lightweight `pywebview` (Windows Edge WebView2 & Linux WebKit2GTK) and bundled local HTML5, CSS3, and Vanilla JS assets—zero external CDNs and zero paid licenses.
- **Matte Charcoal-Black & Electric Violet Skeuomorphism.** Crisp dark charcoal raised/recessed surfaces paired with vivid electric violet accents, tactile hover-to-recess controls, vivid violet custom checkboxes, and clear semantic status pills.
- **Zero-Glitch Layout & Collapsible Navigation.** Smooth collapsible left sidebar with non-overlapping footer controls (`Check for updates`, `Verify a download...`, `Check at startup`), plus a `Wide View` workspace toggle.
- **All 10 Views Wired Live.** Dashboard telemetry pulses & domain health index, Full 360° Scan (23 checks across 4 split categories), Topology path & neighbor map, Watch Mode, Compare PCs, interactive cursor-glancing & blinking Violet Bot in AI Assistant, Nmap Scanner, Wireshark/TShark capture, API Connectors, and default-anonymized Export & SHA-256 Download Verifier.

### Earlier in 5.1.0

**Windows and Linux, read-only, offline-first.** NetGit never changes system settings and sends nothing
anywhere unless you opt in.

### What's new

- **White & Royal Blue Neumorphism.** Crisp white and soft ice-white raised/recessed surfaces paired with
  `#2563EB` Royal Blue accents, explicit light `QPalette` and `NetGitStyle` (`QProxyStyle`) controls, and zero
  offscreen flicker on minimize, restore, or maximize (`NETGIT_NO_EFFECTS=1` supported).
- **Clean NetGit branding.** Streamlined window and primary application title to `NetGit`.
- **Unmistakable checkboxes & selectors.** High-contrast `#2563EB` blue checked badges with white checkmarks,
  light neumorphic unchecked wells, and crisp light dropdowns across Scan, Sidebar, Nmap, Wireshark, Assistant,
  Connectors, and Export.
- **Split Networking & Topology diagnostics.** Distinct `IT Support`, `Networking`, `Topology`, and `Security`
  scan groups, a `Topology & Path` preset, a collapsible Local Topology visual summary in `Full 360° Scan`, and a
  dedicated `Topology` view (`Networking · Path & Hops` and `Topology · Neighbors & VLAN`, anonymized on copy).
- **Interactive AI Assistant bot.** Smooth cursor-glancing eyes, subtle head turn, hover/click feedback, and
  natural blinking (`NETGIT_NO_EFFECTS=1` / `NETGIT_REDUCED_MOTION=1` respected).

### Also in 5.0.0

- **New Qt interface (PySide6, LGPLv3).** NetGit moved from CustomTkinter to Qt 6. The window is opaque and drawn by
  Qt's native compositor, and minimizing, restoring or maximizing is handled in one batched repaint, so the black
  blocks and piece-by-piece redraws are gone. The diagnostic engine, Nmap/TShark/API connectors, AI Assistant and
  default export anonymization are unchanged.
- **White 3D glass look.** Soft elevation shadows, bright top/left highlights and a cool-mist background; the summary
  rail on the right collapses on narrow windows.
- **AI Assistant bot.** A small 3D-style bot with gentle idle motion; it stops with `NETGIT_NO_EFFECTS=1`.
- **Scan progress ring.** Percentage, active layer, elapsed time, completed/total checks, live PASS / WARN / FAIL
  counters and Cancel.
- **Licensing.** Qt is used as shared libraries under the LGPLv3; the installer ships them as separate files plus
  `THIRD_PARTY_NOTICES.txt` and the licence texts. No paid Qt is used.
- **Installer.** The installed app is now a folder (faster start, replaceable Qt libraries). The portable
  `netgit.exe` stays a single file.

### Also in 4.1.0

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
| `NetGit-Setup-v5.2.7.exe` | Windows installer (upgrades earlier versions in place) |
| `netgit.exe` | Windows portable |
| `netgit-linux-x86_64` | Linux x86-64 (`chmod +x`, then run; `sudo` for the privileged checks) |
| `SHA256SUMS.txt` | SHA-256 of the three files above |

### Before you run it

The executables are **not code-signed**, so Windows SmartScreen or antivirus software may warn. Check the SHA-256
first (values are also listed below): `Get-FileHash .\netgit.exe -Algorithm SHA256` on Windows or
`sha256sum netgit-linux-x86_64` on Linux, or use **Verify a download...** inside NetGit. When it matches,
SmartScreen's **More info > Run anyway** is safe. If it does not match, delete the file and download it again.
