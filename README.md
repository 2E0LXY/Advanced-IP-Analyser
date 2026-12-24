# Advanced IP Analyser

![Advanced IP Analyser icon](src/ip_analyser/assets/advanced-ip-analyser.png)

Advanced IP Analyser is an original Windows 10/11, Debian 13, and Android
network diagnostics application. The desktop editions provide network inventory,
bounded web security auditing, and packet-file analysis. Windows uses built-in Microsoft Packet Monitor for live capture;
Debian additionally provides native live packet capture, long-term
Network Security Monitor sessions, and passive Wi-Fi observation. It is designed for home labs, support teams, system
administrators, and authorized network troubleshooting without requiring
Wireshark.

> Use Advanced IP Analyser only on networks, systems, and radio traffic you own
> or are explicitly authorized to inspect.

## Download

[![Download Android APK](https://img.shields.io/badge/ANDROID-DOWNLOAD_APK_1.2.13-3DDC84?style=for-the-badge&logo=android&logoColor=white)](https://github.com/2E0LXY/Advanced-IP-Analyser/releases/download/android-v1.2.13/Advanced-IP-Analyser-Android-1.2.13.apk)
[![Download Windows](https://img.shields.io/badge/WINDOWS-DOWNLOAD_3.0.9-0078D4?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/2E0LXY/Advanced-IP-Analyser/releases/download/v3.0.9/Advanced-IP-Analyser-Setup-3.0.9.exe)

| Platform | Current version | Download | Installation help |
| --- | ---: | --- | --- |
| **Android phone/tablet** | **1.2.13** | **[Download the signed APK](https://github.com/2E0LXY/Advanced-IP-Analyser/releases/download/android-v1.2.13/Advanced-IP-Analyser-Android-1.2.13.apk)** | **[Android installation instructions](docs/ANDROID-INSTALL.md)** |
| Windows 10/11 | 3.0.9 | [Download the Windows installer](https://github.com/2E0LXY/Advanced-IP-Analyser/releases/download/v3.0.9/Advanced-IP-Analyser-Setup-3.0.9.exe) | Run the downloaded `.exe`; the installer closes and upgrades running copies |
| Debian 13 | 3.0.9 | [Download the Debian package](https://github.com/2E0LXY/Advanced-IP-Analyser/releases/download/v3.0.9/advanced-ip-analyser_3.0.9_all.deb) | Install with `sudo apt install ./advanced-ip-analyser_3.0.9_all.deb` |

> **Looking for Android?** The signed Android APK is included on the main
> **Latest** release page alongside Windows and Debian. Android also retains a
> separate version tag for its independent build and signing history.

[All releases](https://github.com/2E0LXY/Advanced-IP-Analyser/releases)
· [Read the instruction book](output/pdf/Advanced-IP-Analyser-Instruction-Book.pdf)
· [Report a problem](https://github.com/2E0LXY/Advanced-IP-Analyser/issues)

## Application overview

**New in v3.0.9:** Wireshark 5.0 style packet viewer (themes, zoom, Delta/PID/Proc Name/Tag columns, Distribution, I/O graph averages, Zstandard captures, QUIC labels). v3.0.8: the DNS benchmark tests 78 public resolver endpoints (42 added). v3.0.7: `gateway-report` refuses redirects and never echoes the API secret. v3.0.6: Defensive checks for deauthentication floods, credential guessing and USB keystroke-injection devices (`usb-audit`); domain, device and address traffic trends over 30 minutes, 1 hour and 24 hours (`traffic-report`); read-only Clash/Mihomo gateway statistics (`gateway-report`).

**v3.0.3:** The Cyber Platform opening dashboard brings local device inventory, LAN port observations, exposure-priority indicators, recent device changes and discovery history into one view. It does not claim verified CVEs or Internet exposure without independent evidence. The original Dashboard and specialist workspaces remain available.


![Scanner overview](docs/images/scanner-overview.png)

The tabbed desktop layout opens on a dark network dashboard with scan totals, live interface
traffic, recent tool activity, favorite hosts, and local adapter details. The
Network Scan page combines target selection, scan profiles, TCP-port controls,
live progress, expandable service results, inventory exchange, and remote actions.

## Feature map

| Area | Features |
| --- | --- |
| Dashboard | Live scan metrics, interface traffic, recent actions, favorite hosts, and local IP/MAC/gateway details |
| Network discovery | IPv4/IPv6 addresses, CIDRs, inclusive ranges, exclusions, recurring scans, active-interface presets, `/24` shortcut, bounded local IPv6 NDP discovery, reachability, connection or ICMP latency, DNS/NetBIOS names, local MAC addresses, cached IEEE vendor lookup |
| Asset profiles | Conservative device type, operating system/version, model, and confidence inferred from manufacturer, services, HTTP metadata, and protocol banners without credentials or agents |
| TCP services | Custom ports/ranges, common and web presets, optional all-65,535-port scan, expandable port rows, safe HTTP/TLS/banner metadata, cancellable two-stage discovery |
| Results workflow | Live filtering and sorting, alternating rows, clickable services, copy IP/detail, selection-aware export, keyboard and context-menu actions |
| Favorites | Persistent saved devices, MAC-first identity, refreshed IP observations, editable notes, rescan, removal, import, selected export |
| Inventory | CSV/JSON/XML/escaped-HTML export, bounded JSON/XML import, spreadsheet-formula protection, atomic favorites updates |
| Device access | HTTP, HTTPS, FTP, SMB, SSH, RDP and Telnet launchers; Ping, Tracepath, Wake-on-LAN; confirmed delayed SSH shutdown/reboot and abort |
| Smart home | Direct local control for TP-Link Kasa/Tapo with secure desktop credential storage, Smart Life/Tuya, Shelly Gen1/Gen2+, Tasmota, WLED, and Philips Hue; local Home Assistant connection for lights, switches, fans, locks, covers, climate, media, vacuums, scenes and other controllable entities; generic local action runner; secure VPN-routed remote use |
| Packet engine | Native Linux `AF_PACKET` capture, built-in Windows `pktmon` live capture with optional Npcap/Wireshark fallback, selected-host/service scope, immediate scope reduction, Ethernet PCAP/PCAPNG/gzip reading, protocol summaries and byte preview |
| Display filters | IP/CIDR, TCP/UDP ports, DNS, HTTP, TLS, ICMP, ARP, TCP flags, lengths, comparisons, text/regex matching, boolean expressions, 20 quick filters, saved named filters |
| Network Security Monitor | Up to 24-hour sessions across all observed ports and both directions, minute timeline, conversations, devices, DNS, TCP diagnostics, behavioural baselines, colour-coded findings, alerts, bookmarks, reports, retention, history |
| Live connections | Windows/Debian inbound, outbound and listening endpoint table, owning process/PID, protocol and state, approximate public destination organisation/location, movable and zoomable OpenStreetMap view with clickable clustered application-detail pins, filtering, CSV/JSON export and in-app `?` help |
| Network intelligence | Conservative duplicate-device resolution, explainable 0-100 exposure priority, automatic Infrastructure/Server/Admin/IoT/Workstation zones, field/CIDR/risk queries with AND/OR/NOT, device-to-service dependency GraphML and versioned JSON export |
| Network Operations | Continuous scan-baseline comparison, ARP/NDP conflict review, native SNMPv2c system queries, authenticated SNMPv3 LLDP/CDP table walks, DNS/mDNS and SSDP discovery, top-talkers evidence, capture-provider detection, TCP loss/p95/jitter, iPerf3, CISA KEV review, scheduled scans, quiet hours, local reports and optional HTTPS webhooks |
| Windows security posture | Read-only, explainable status for firewall profiles, antivirus provider, Defender real-time protection, SMB 1.0, UAC, active network categories and configured DNS resolvers; unknown results remain visibly unverified, with copy and local JSON export |
| DNS benchmark | Real UDP DNS A-record queries to 78 public resolver endpoints, one to five rounds, adjustable inter-round delay and timeout, average/jitter/reply ranking, filtering, stoppable partial results, copyable report, and a post-test shortcut to Windows DNS settings |
| Windows Wi-Fi Analyzer | Nearby SSIDs/BSSIDs, measured dBm, channel and advertised bandwidth, scrollable two-hour signal history, 1–5 second refresh, channel-overlap graph, security, adapter status, saved profiles, confirmed password reveal, credential-free CSV export |
| System Monitor | Local-only CPU, memory, storage and network history, cautious bottleneck diagnosis, top-process attribution, process identity tied to creation time, explicit unavailable states, pause and bounded JSON flight-recorder export |
| Disk Usage | Read-only bounded folder analysis, largest folders and files, live progress, file-name filtering, proportional size map, cancellation and CSV export |
| Passive Wi-Fi | Monitor-mode AP/client discovery, BSSID manufacturer, channel/bandwidth graph, measured signal with scrollable two-hour history, 1–5 second analysis refresh, security/WPS review, beacons/data/probes, passive EAPOL observation, bounded comparison history, PCAP/JSON/CSV/HTML reports |
| Web Security Audit | Same-host bounded crawler, path exclusions, extra allowed hosts, custom headers, page/form/technology inventory, TLS fingerprint, security-header, cookie, cleartext, mixed-content, directory-listing, CORS, and password-form observations, HTML/JSON reports |
| AI intelligence | Separate OpenAI, Gemini, and OpenRouter keys in Debian Secret Service or Windows Credential Manager; supplier-native live model lists; exact outbound preview; redaction; explicit consent; evidence-backed advisory analysis |
| Updates | Automatic GitHub release check, flashing button, platform-specific asset selection, trusted release URL, SHA-256 verification, package/installer checks, close/install/restart workflow |
| Help Centre | A contextual `? Help` control in every main workspace, direct links to the relevant guide, full-text search across all guides, interpretation and limitation notes, safe-use guidance, and copyable instructions |
| Debian packaging | Reproducible `.deb`, Lintian/AppStream/desktop validation, install/GUI/remove smoke test, release checksum, optional signed GitHub Pages APT feed |
| Windows packaging | Self-contained x64 application, per-user Inno Setup installer, native launcher adaptations, smoke test, checksum, and GitHub build-provenance attestation |
| Android companion | Native Kotlin/Compose dashboard, bounded LAN discovery, common-service checks, nearby Wi-Fi list plus channel-bandwidth graph and scrollable two-hour dBm history, real UDP DNS resolver benchmark, ping/reachability, DNS, port and HTTP diagnostics |

Scan rows appear as each host finishes its bounded port checks. Hostnames, vendor names, and service fingerprints are added as discovery completes. The first vendor lookup downloads public IEEE MA-L/MA-M/MA-S assignment lists into the local cache; no device MAC address is sent to IEEE. A blank hostname or OS means the network did not provide enough evidence to identify it reliably.

## Windows 10/11 installation

Download `Advanced-IP-Analyser-Setup-VERSION.exe` from the
[latest release](https://github.com/2E0LXY/Advanced-IP-Analyser/releases/latest)
and run it. The per-user installer does not require Python and normally does not
require administrator rights. It adds Start-menu and optional desktop shortcuts.

Windows supports scanning, inventory, fingerprinting, Wake-on-LAN, web auditing,
AI analysis, TP-Link Kasa/Tapo smart-home control, saved PCAP/PCAPNG inspection,
selected-host live capture through built-in Microsoft Packet Monitor, display filters, reports, and Windows-native
Ping, Traceroute, SMB, SSH, and Remote Desktop launchers. Linux `AF_PACKET` live
Network Security Monitor sessions and monitor-mode Passive Wi-Fi remain Debian
13-only. No third-party Windows capture driver is required for normal capture.
See [Windows edition details](docs/WINDOWS.md).

## Android installation

**[Download the current signed Android APK](https://github.com/2E0LXY/Advanced-IP-Analyser/releases/download/android-v1.2.13/Advanced-IP-Analyser-Android-1.2.13.apk)**
and open it on a phone or tablet running Android 8.0 or later. Android may ask
you to allow installation from the browser or file manager used to open the APK.
See the **[step-by-step Android installation guide](docs/ANDROID-INSTALL.md)** for
installation, updating, permissions and checksum verification.

The Android companion includes a mobile version of the dark network dashboard, bounded LAN discovery,
common TCP service checks, nearby Wi-Fi security review, and ping/reachability,
DNS, port, and HTTP diagnostics, plus a live DNS destination table and map. Android protects other devices' MAC addresses,
saved Wi-Fi passwords, raw packet capture, and unrestricted background Wi-Fi
scanning, so those desktop features are not presented as available on Android.
See the [Android build guide](android/README.md).

## Live Connections and destination map

Open **Connections** on Windows or Debian to see inbound,
outbound and listening endpoints with their owning application/PID, protocol,
state and approximate public destination. The OpenStreetMap view is fully
interactive: drag to move, use the mouse wheel or `+`/`−` controls to zoom, and
select **Fit destinations** to bring every current marker into view. Blue
markers are outbound, orange markers are inbound, and numbered markers combine
overlapping destinations. Click a marker or cluster for all available process,
executable, PID, protocol, endpoint, state, organisation and location detail.
The table filter also filters the map.

Select the map's `?` button for built-in help covering what the feature does,
how to use it, how it works, why it is useful, and its privacy limitations.
Only public remote IP addresses are sent to `ipwho.is` for approximate location;
visible tiles are requested from OpenStreetMap. Process names, PIDs, private or
local addresses and the full connection table are not sent to either service.
Locations often identify a network provider or data centre and are not evidence
that a person, device or connection is malicious.

## Debian 13 installation

Download the newest `advanced-ip-analyser_VERSION_all.deb` from the
[Releases page](https://github.com/2E0LXY/Advanced-IP-Analyser/releases/latest),
then run:

```sh
cd ~/Downloads
sudo apt install ./advanced-ip-analyser_3.0.9_all.deb
```

Launch it from the desktop application menu or run:

```sh
advanced-ip-analyser-gui
```

The package installs Python, Tk, hardened XML parsing, psutil traffic counters, ping, IP-route tools,
desktop integration, PolicyKit, and `libsecret-tools` for secure AI-key storage. `iw` is recommended for Passive
Wi-Fi Watch. Optional service launchers use Debian packages such as OpenSSH,
FreeRDP, GVfs, Tracepath, and Telnet when installed.

### Run from source

```sh
sudo apt update
sudo apt install python3 python3-venv python3-tk python3-defusedxml python3-psutil \
  iputils-ping iproute2 pkexec libsecret-tools iw xdg-utils
git clone https://github.com/2E0LXY/Advanced-IP-Analyser.git
cd Advanced-IP-Analyser
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -e .
.venv/bin/advanced-ip-analyser-gui
```

Raw packet capture and temporary Wi-Fi monitor interfaces require elevated Linux
capabilities. The desktop remains unprivileged and asks PolicyKit to run only the
installed, root-owned, narrowly validated helper when necessary. Do not launch
the complete GUI with `sudo`.

## Scanning and service discovery

1. Select an interface subnet, enter one or several address/range/CIDR targets,
   use **Scan all networks** for detected LAN/VPN/VLAN interfaces and online
   Tailscale peers, or use the `/24` shortcut. Leave **Include local IPv6**
   enabled to add bounded NDP-discovered IPv6 neighbours to the same scan.
2. Optionally enter excluded addresses/ranges/CIDRs and choose an in-app repeat
   interval for scheduled inventory refreshes.
3. Choose Fast, Balanced, or Accurate, or set timeout/workers manually.
4. Enter TCP ports and ranges. Right-click the field for common, web/application,
   all-port, or clear presets.
5. Press **Scan**. Reachable hosts and ports appear first; bounded service-detail
   discovery follows as a separate phase.
6. Expand a host to inspect ports, asset type, inferred OS, and available metadata. Model evidence remains available in inventory exports when discovered.

Detected details can include HTTP status, Server and Powered-By headers, page
title, content type, redirects, authentication realm, TLS protocol/cipher, and
safe protocol greetings. Discovery is unauthenticated and does not exploit or
log in to a service.

Supported targets are IPv4/IPv6 addresses, CIDRs, and inclusive ranges, with
commas, semicolons, or new lines accepted between multiple scopes. Overlaps are
deduplicated and each invocation remains limited to 65,536 unique addresses.
Full TCP-port scans should be restricted to a small number of authorized targets.

Normal IPv6 LANs use `/64` prefixes and cannot be exhaustively enumerated. When
**Include local IPv6** is enabled, the Scan action sends a bounded all-nodes
multicast probe on active interfaces, reads the operating system's NDP neighbour
table, adds the machine's own usable IPv6 addresses, and submits that discovered
set alongside the entered IPv4 targets to one concurrent worker pool. Progress,
cancellation, service discovery and exports cover both families together.
Link-local addresses retain their interface scope. If IPv6 is unavailable, the
IPv4 portion continues instead of failing the complete scan.

## Favorites, inventories, and device actions

- **Add favorite** stores selected devices under
  `~/.config/advanced-ip-analyser/favorites.json`.
- MAC-first identity retains the device note when DHCP changes an address.
- **Refresh favorites** rescans saved addresses.
- **Export** writes selected visible rows, or all visible rows when none are
  selected, to CSV, JSON, XML, or escaped HTML.
- **Import** accepts bounded Advanced IP Analyser JSON and XML inventories.
- Double-click or press Enter on supported services to open them with Debian's
  native application handlers.
- Wake-on-LAN uses the matching active-interface broadcast where possible.
- Shutdown/reboot/abort require confirmation and non-interactive SSH keys;
passwords are never requested or stored.

## AI evidence analysis

The **AI Settings** footer button configures OpenAI, Gemini, or OpenRouter.
Each provider has a separate API key stored by Debian's Secret Service through
`secret-tool`; keys are never written to the settings JSON, command arguments,
logs, exports, or Git. **Refresh models** queries the selected supplier's live
model-list API and saves the chosen model identifier.

After a scan, **AI analysis** can prepare device classification, snapshot and
behavioural changes, vulnerability/attack-path priorities, unknown or remapped
service indicators, rogue-infrastructure indicators, a low-noise scan plan,
topology/dependency inference, natural-language asset search, defensive
remediation drafts, and address-capacity analysis. “Unknown service” is used
instead of claiming unsupported zero-day detection.

Every request follows this workflow:

1. The app builds a bounded JSON evidence payload.
2. IP addresses, MAC addresses, and hostnames are excluded by default.
3. Credential-, cookie-, token-, password-, and key-labelled fields are removed.
4. Raw packet payloads are never included.
5. The exact outbound JSON is displayed for review.
6. The user must explicitly approve that preview before it can be sent.

AI results are advisory. Network-derived strings are treated as untrusted data,
not instructions. AI has no route to privileged helpers, scanning controls,
remote actions, firewall execution, or automatic enforcement. Remediation rules
are drafts that require platform-specific validation and a rollback plan.

Completed scans are recorded in
`~/.local/share/advanced-ip-analyser/scan-history.sqlite3` so changes can be
compared over time. Capacity estimates use observed reachable-address counts;
they are not presented as DHCP lease or pool data. The latest bounded Network
Watch session is also included when available, giving the approved request
traffic, DNS, flow-diagnostic, anomaly, and rogue-DHCP evidence without raw
packet payloads.

## Native Web Security Audit

![Web Security Audit](docs/images/web-security-audit.png)

Select a discovered HTTP/HTTPS host and press **Web audit**, or open the tool and
enter an authorized URL. The audit requires an explicit authorization checkbox.
It uses read-only `GET` requests, remains on the initial/allowed hosts, follows at
most five link levels, reads at most 100 pages and 20 MiB total, and supports path
exclusions, custom request headers, and additional allowed hostnames.
All operator-supplied custom headers are confined to the original scheme,
hostname, and port and stripped from cross-origin links and redirects. HTTPS
page requests always require normal certificate and hostname verification.

The results include crawled pages, titles, links, forms, disclosed technologies,
TLS certificate validation, protocol/cipher/certificate fingerprint, errors, and prioritized observations
for transport, headers, cookies, framing, CORS, mixed content, directory indexes,
and password forms. Reports export as escaped HTML or structured JSON.

This is a defensive configuration and exposure review. It does not send SQL
injection/XSS payloads, brute-force credentials, exploit vulnerabilities, upload
files, change server data, bypass authentication, or claim Acunetix/Invicti
commercial scanner parity. See the [feature comparison](docs/FEATURE_PARITY.md).

## Built-in packet analysis

![Packet display filters](docs/images/packet-display-filters.png)

Wireshark, tshark, tcpdump, libpcap, and third-party packet Python libraries are
not required. Windows uses built-in `pktmon`; Debian uses native `AF_PACKET`.
**Packets → Capture selected host/service** retains only the selected
IP scope and optional selected port for 1-300 seconds and no more than 100,000
packets. **Open capture file for selection** reads bounded Ethernet PCAP, PCAPNG,
and gzip- or Zstandard-compressed captures.

The viewer follows the Wireshark 5.0 layout with 16 themes (dark, light, colour-blind and
high-contrast), zoom, Delta/PID/Proc Name/Tag columns, a Distribution dialog, an I/O graph
with SMA/EWMA averages, CSV export, and QUIC labelling from header bits (no decryption).
See [docs/PACKET_ANALYSIS.md](docs/PACKET_ANALYSIS.md).

The viewer shows packet number/time, endpoints, TCP/UDP ports, protocol, original
length, summary, and the first 512 captured bytes. Supported summaries include
VLAN, IPv4/IPv6 extension headers and fragments, ARP, TCP, UDP, DNS/mDNS, DHCP,
SSDP, NTP, NBNS, ICMP/ICMPv6, GRE, ESP, AH and OSPF.

### Display-filter language

```text
ip.addr == 192.168.1.10
ip.addr == 192.168.1.0/24 && (http || dns)
tcp.port == 443
tcp.flags.syn == 1 && tcp.flags.ack == 0
dns.flags.response == 0
dns.qry.name contains "example.com"
http.request.method == "GET"
http.host contains "example.com"
http.request.uri contains "/login"
http.response.code == 404
tls.handshake.type == 1
frame.len > 1000
```

Operators: `==`, `!=`, `>`, `<`, `>=`, `<=`, `contains`, `matches`, `&&`,
`||`, `!`, and parentheses. Filters alter displayed rows only, never the capture.
The expression and regex parsers are bounded and do not call `eval`.

See [the complete filter reference](docs/DISPLAY_FILTERS.md).

## Network Security Monitor

![Network Security Monitor dashboard](docs/images/network-watch-dashboard.png)

Open **Packets → Network Security Monitor** for continuous analysis. Select
`any` to observe every available interface, or select one interface for a narrower
view. The monitor applies no port or direction filter: it analyses every inbound
and outbound packet visible to the selected Linux capture interface. Choose a
duration and capture detail:

- **Headers only (recommended):** retain 128 bytes per packet.
- **Protocol details:** retain 512 bytes per packet.
- **Full packets:** retain complete payloads within the global safety bounds.

The Network Security Monitor provides:

- per-minute packet and byte timeline;
- bidirectional flows, duration, packets, bytes, and TCP health;
- device traffic, peers, external peers, ports, protocols, and DNS names;
- DNS query/response history and failure codes;
- protocol and service totals;
- handshake timing, resets, zero windows, and conservative retransmission and
  out-of-order estimates;
- new-device, connection fan-out, port-scan, public inbound-attempt, large
  outbound-transfer, uncommon outbound-port, clear-text remote-protocol,
  long/high-variety DNS, traffic-baseline, DNS-failure, regular-timing, reset,
  retransmission, unanswered-SYN, ARP ownership, and multiple-DHCP findings;
- user rules for new devices, traffic, unanswered connections, destination,
  port, and DNS text;
- optional desktop notifications, reports, bookmarks, seven-day/250 MiB ordinary
  capture retention, and SQLite history.

Alert, warning, and notice rows are colour-coded. Findings are explainable
indicators for investigation, not declarations that a system is compromised.
This is a visibility and alerting tool, not an IDS/IPS: it does not block traffic.
Sessions remain bounded to 100,000 packets, and encrypted payloads remain encrypted.

See [Network Security Monitor documentation](docs/NETWORK_WATCH.md).

## Windows Wi-Fi Analyzer

Open the top-level **Wi-Fi Analyzer** tab on Windows 10 or 11. The complete
analyzer is embedded in that workspace and uses Windows'
native WLAN service to list wireless adapters, nearby network names, measured RSSI,
channel and advertised HT/VHT bandwidth, security, the active connection, and saved
profiles. **Signal history** records at a chosen 1–5 second interval for up to two
hours and scrolls back in time. **Channel graph** shows 2.4, 5, or 6 GHz overlap;
an unavailable width is labelled instead of guessed. Nearby results can be exported
to CSV; credentials are never included.

Saved passwords remain masked. To inspect one key already stored on the current
computer, select its profile and confirm **Reveal selected password**. The app
requests only that profile, retains the result only in memory, provides an
immediate Hide action, and clears a matching copied clipboard value after 30
seconds. Windows controls access and may require an administrator account.

## System Monitor

Open the **System** tab to see live CPU and memory pressure,
storage and network throughput, a bounded history graph, and the processes most
responsible for current CPU, memory, and storage activity. Process CPU is
normalized across logical processors and process rows use PID plus creation time
so a recycled PID cannot silently change identity.

The diagnosis names a dominant CPU, memory, or storage signal only when the
measured sample supports it. Missing providers remain **Unavailable** rather than
becoming plausible-looking zeroes. Pause freezes the view, while **Export flight
recorder** saves the bounded local sample history to JSON. No system telemetry is
sent to a remote service and the page cannot terminate or reprioritize processes.

## Disk Usage

Open **Disk Usage**, choose a folder and select **Analyze**. The read-only scan
shows the largest folders and files, a proportional size map, live progress and
a searchable results list. The file limit keeps very large scans bounded;
symbolic links are not followed, inaccessible items are counted, and the scan
can be cancelled. Results can be exported to CSV. The feature does not delete,
move, compress or otherwise change files.

## Passive Wi-Fi Watch

![Passive Wi-Fi Watch](docs/images/passive-wifi-watch.png)

Open **Packets → Passive Wi-Fi Watch** with a compatible Linux wireless adapter.
The helper creates a temporary virtual monitor interface and validates every
adapter, monitor name, channel, and duration argument. The managed interface is
left in place where the driver supports concurrent interfaces.

Passive Wi-Fi Watch can display SSID, BSSID, channel, driver-provided signal,
Open/WEP/WPA/WPA2/WPA3 advertisement, beacon/data counts, client MAC addresses,
probe-request names, passive EAPOL presence, offline manufacturer names, and
cautious findings for Open, WEP, legacy WPA, and advertised WPS. Captures can be
retained as radiotap PCAP and observations exported as JSON, CSV, or escaped HTML.
Completed observations are stored in a bounded local history so the two latest
snapshots can be compared for new, missing, or changed security advertisements.

It intentionally does **not** deauthenticate clients, inject frames, create rogue
access points, capture credentials, crack passwords/keys, or perform denial of
service. Signal and security labels depend on adapter metadata and advertised
information elements.

See [Passive Wi-Fi Watch documentation](docs/PASSIVE_WIFI.md).

## Automatic verified updates

After startup the application checks the latest GitHub release. If a newer tag
contains the expected Debian package and GitHub SHA-256 digest, a button flashes
in the footer. After confirmation the app:

1. downloads from the exact project release URL with a 50 MiB limit;
2. verifies SHA-256 and Debian package name/version;
3. starts the detached updater and closes the current process;
4. requests PolicyKit authorization for `apt-get install`; and
5. reopens the installed application.

Use **Help → Check for updates** for a manual check.

## Command-line interface

```sh
# Scan and export
advanced-ip-analyser scan 192.168.1.0/24 --output inventory.csv
advanced-ip-analyser scan 192.168.1.10-192.168.1.30
advanced-ip-analyser scan-local-ipv6 --interface eth0 --output ipv6-inventory.csv

# Wake-on-LAN
advanced-ip-analyser wake AA:BB:CC:DD:EE:FF

# Interfaces and selected-host capture
advanced-ip-analyser capture-interfaces
advanced-ip-analyser capture 192.168.1.20 --interface enp1s0 --port 443 \
  --duration 10 --output host.pcap

# Read and display-filter a recording
advanced-ip-analyser open-capture host.pcap \
  --filter 'ip.addr == 192.168.1.20 && tcp.port == 443'

# Watch and analyze over time
advanced-ip-analyser watch --interface any --duration 900 --snaplen 128 \
  --report watch.html
advanced-ip-analyser analyse-capture host.pcap --report analysis.json

# Bounded read-only website audit
advanced-ip-analyser web-audit https://server.example \
  --max-pages 25 --max-depth 2 --exclude /logout --report web-audit.html
```

Run `advanced-ip-analyser COMMAND --help` for every option.

## Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| `F5` | Start scan |
| `Escape` | Cancel active scan |
| `Ctrl+F` | Focus results filter |
| `Ctrl+O` | Import inventory |
| `Ctrl+S` | Export inventory |
| `Ctrl+Shift+C` | Copy selected host/service detail |
| `Enter` | Open selected supported service |
| Double-click | Open service or preferred web endpoint |
| Right-click | Service action, copy, expand/collapse, or port preset |

## Files and privacy

| Path | Purpose |
| --- | --- |
| `~/.config/advanced-ip-analyser/favorites.json` | Saved devices and notes |
| `~/.config/advanced-ip-analyser/packet-filters.json` | Named display filters |
| `~/.config/advanced-ip-analyser/alert-rules.json` | Network Security Monitor rules |
| `~/.config/advanced-ip-analyser/ai-settings.json` | Provider, model selections, and request bound; never API keys |
| `~/.local/share/advanced-ip-analyser/network-watch.sqlite3` | Session history and baselines |
| `~/.local/share/advanced-ip-analyser/scan-history.sqlite3` | Bounded completed-scan snapshots and change evidence |
| `~/.local/share/advanced-ip-analyser/captures/` | Ordinary Network Security Monitor recordings |
| `~/.local/share/advanced-ip-analyser/bookmarks/` | Bookmarked recordings and notes |
| `~/.local/share/advanced-ip-analyser/wifi-captures/` | Passive Wi-Fi recordings |

AI API keys are separate Secret Service keyring entries for OpenAI, Gemini, and
OpenRouter. The application has no analytics or telemetry service. Network inventories,
captures, rules, favorites, and reports stay on the computer unless the user
explicitly exports, copies, or approves an AI outbound preview. The update checker
contacts this project's GitHub Releases API.

## Troubleshooting

- **No hosts:** verify the target/subnet and try Accurate; firewalls may block
  ping while TCP ports remain reachable.
- **Packet authorization unavailable:** install the `.deb`; source-tree helpers
  are deliberately refused for privileged execution.
- **No wireless adapters:** confirm `/sys/class/net/INTERFACE/wireless`, install
  `iw`, and use an adapter/driver supporting virtual monitor interfaces.
- **A Wi-Fi channel fails:** remove unsupported channels from the channel list.
- **SSH action fails:** configure key authentication and required remote `sudo`
  permission; interactive passwords are intentionally unsupported.
- **Service will not open:** install its Debian client/desktop handler.
- **Update fails:** download the package from Releases and use `sudo apt install
  ./PACKAGE.deb`; verification failures should never be bypassed.

## Build, test, and release

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q src tests
sh packaging/build-deb.sh
```

Tag CI runs the complete suite in Debian 13, builds the `.deb`, runs Lintian,
validates desktop/AppStream metadata, installs and launches the GUI under Xvfb,
removes the package, generates `SHA256SUMS`, publishes release assets, and
deploys the public signed APT feed described in
[APT_REPOSITORY.md](docs/APT_REPOSITORY.md).

The separate official-Debian candidate uses a non-native `3.0 (quilt)` source
package and Debian unstable CI. It builds source and binary artifacts, runs
Lintian and autopkgtest, and disables the upstream self-updater so archive
packages remain managed by APT. See the [official Debian inclusion
guide](docs/DEBIAN_INCLUSION.md) for the ITP and sponsorship stages.

## Documentation

- [Complete instruction book (PDF)](output/pdf/Advanced-IP-Analyser-Instruction-Book.pdf)
- [Instruction book source](docs/USER_GUIDE.md)
- [Display filters](docs/DISPLAY_FILTERS.md)
- [Network Security Monitor](docs/NETWORK_WATCH.md)
- [Passive Wi-Fi Watch](docs/PASSIVE_WIFI.md)
- [Packet engine and safety boundaries](docs/PACKET_ANALYSIS.md)
- [Feature parity](docs/FEATURE_PARITY.md)
- [APT repository publishing](docs/APT_REPOSITORY.md)
- [Official Debian inclusion and sponsorship](docs/DEBIAN_INCLUSION.md)
- [Windows 10/11 edition](docs/WINDOWS.md)

## Independence, license, and scope

This is a clean, independent GPL-3.0-or-later implementation. It contains no
Angry IP Scanner or Famatech Advanced IP Scanner source, history, branding, or
assets and is not affiliated with those projects. Radmin is not bundled; the
application uses operating-system-provided or separately installed SSH, RDP,
SMB, HTTP(S), FTP, and Telnet clients.

Copyright © 2026 Daren Loxley (2E0LXY).
