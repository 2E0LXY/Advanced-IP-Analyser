# Changelog

## Unreleased

- New Servers page for Windows and Debian: saved SSH server profiles with groups, host-key verification with SHA-256 fingerprints, live monitoring and an overview of all servers, docker/podman container control, command snippets run on several servers, an SFTP file browser, terminal launch and Wake-on-LAN. Uses the system OpenSSH client with key or agent login only; no passwords are stored.
- New read-only `server-status` command for a saved server or `user@host`, as text or JSON.

## 3.0.9 - 2026-12-24

- Packet viewer redesigned in the Wireshark 5.0 style: menu bar, toolbar, filter bar, colour-coded list, details tree, hex pane with byte highlighting and I/O graph. Adds 16 built-in themes (including colour-blind and high-contrast sets), Dark/Light/System appearance, contrast levels, personal `.jsonc` themes with a theme designer, and zoom.
- New Delta, PID, Proc Name and Tag columns; process names come from a live socket snapshot and apply only to captures made on this computer.
- New Distribution dialog (up to four fields), I/O graph SMA and EWMA averages, CSV export with optional UTF-8 BOM, and Zstandard (`.zst`) capture open/save (needs Python 3.14 or the `zstd` tool).
- QUIC packets are labelled from header bits (no decryption or HTTP/3 decoding). Display filters accept English `and`/`or`/`not` and curly quotes, plus a `quic` protocol.

## Android 1.2.13 - 2026-12-24

- DNS benchmark tests 78 public resolver endpoints (42 added, including NextDNS, Neustar, UncensoredDNS, OpenNIC, SafeDNS, LibreDNS, Quad101 and their secondaries). Addresses are not individually verified; non-responders show as timeouts.

## 3.0.8 - 2026-12-24

- DNS benchmark tests 78 public resolver endpoints (42 added, including NextDNS, Neustar, UncensoredDNS, OpenNIC, SafeDNS, LibreDNS, Quad101 and their secondaries). Addresses are not individually verified; non-responders show as timeouts.

## Android 1.2.12 - 2026-11-17

- Fixed the LAN scan progress counter jumping from full to a larger total. Silent addresses are now retried inside the same scan step, so progress counts addresses once from 0 to the total.
- Wi-Fi channel chart now fits the screen so the channel numbers along the bottom are visible without scrolling; the legend scrolls separately and overlapping network labels are skipped.
- The header shows "Not on Wi-Fi/LAN" instead of "Unavailable" when there is no local IPv4 address, for example on mobile data.

## 3.0.7 - 2026-12-01

- `gateway-report` now refuses HTTP redirects, so the API secret can only be sent to the gateway you named, and no longer prints the secret in header-validation errors. Upgrade from 3.0.6.

## 3.0.6 - 2026-12-01

- New read-only `gateway-report` command summarises live connections from a Clash/Mihomo gateway by domain, proxy node, routing rule, device and address. The gateway must be on a private network.
- Network Security Monitor now names public destinations from DNS answers and TLS server names and stores per-domain traffic with its addresses and devices.
- New `traffic-report` command summarises stored sessions over 30 minutes, 1 hour or 24 hours: trend, top domains, devices and public addresses. Location lookups are optional (`--geo`).
- Wi-Fi capture analysis flags deauthentication/disassociation floods and reports 802.11w protected-management-frame status per access point, with advice to require PMF.
- Network monitor flags credential-guessing patterns: repeated new connections from one source to an SSH, RDP, SMB, FTP, Telnet, VNC or database port.
- New read-only `usb-audit` command (Linux) flags keyboard-plus-storage, keyboard-plus-network and gadget-vendor USB devices, the layout used by keystroke-injection tools.

## 3.0.5 - 2026-11-20

- Replaced the Local AI token and pairing tab with a plain Assistant chat that uses the AI provider saved in Settings.
- The Assistant can propose scans, monitoring and single router commands over SSH key login; each action needs separate approval showing the exact command.
- Router commands are allowlisted and VPN or tunnel changes, firmware flashing, password changes and telemetry are blocked.
- Device IP and MAC addresses are only shared with the AI provider when explicitly ticked.

## Android 1.2.11 - 2026-11-17

- Improved LAN discovery so fewer devices are missed. A refused TCP connection now counts as proof a host is alive, and every silent address is re-probed with longer ICMP and TCP timeouts to catch Wi-Fi devices in power-save. Android 10+ blocks ARP and neighbour-table reads, so discovery no longer depends on them.

## Android 1.2.10 - 2026-11-17

- Bounded the DNS monitor's forwarding queue. When a resolver is unreachable, excess queries are now dropped so apps retry, instead of queuing without limit and returning stale answers or exhausting memory.

## 3.0.4 - 2026-11-17

- Limited display-filter `matches` expressions to two repetition operators and 1,024 characters, preventing polynomial backtracking from freezing the interface.
- Prefixed spreadsheet-formula characters, including after leading whitespace, in Wi-Fi and connection CSV exports.
- Webhooks and update downloads now refuse redirects that leave HTTPS.
- Added timeouts to the Debian update helper and removed unused imports.

## Android 1.2.9 - 2026-11-17

- SSH and SFTP now remember host keys on first contact and refuse a changed key; previously every key was accepted.
- Disabled cloud backup of the saved inventory, pairing data and SSH host keys.
- The SSH password and desktop pairing token are no longer kept in saved instance state.
- The desktop peer listener now bounds request size and concurrency, reports bind failures and no longer crashes on empty error replies.
- DNS monitoring answers queries concurrently, so one slow resolver no longer stalls device DNS; event updates are atomic and location lookups are bounded.
- TLS inspection sends the server name, DNS reply parsing is bounds-checked, SSH commands time out after 60 seconds and inventory CSV exports neutralise spreadsheet formulas.

## 3.0.2 - 2026-11-14

- Replaced the Network Scan SVG topology export with a directly rendered, lossless PNG image.
- Improved multi-row topology routing so connection lines remain visible and do not pass behind host cards.
- Added an explicit Pillow runtime dependency and Debian `python3-pil` package requirement for consistent Windows and Linux export support.

## 3.0.1 - 2026-11-14

- Replaced completed `Not resolved` hostname placeholders with clean blank cells.
- Hid Tailscale MagicDNS tailnet suffixes such as `fennec-pinecone.ts.net` in scan and favourite hostname displays while retaining the resolved hostname.
- Stopped descriptive DNS hostnames from being misread as operating-system evidence or OS versions.
- Removed the sparsely populated Model column from the primary scan table while retaining model data in inventory, favourites and exports.

## 3.0.0 - 2026-11-12

- Added a unified Network Operations workspace for changes, infrastructure, traffic, performance, lifecycle review and automation.
- Added persistent inventory-baseline comparison, new/missing/changed device evidence and ARP/NDP duplicate-address review.
- Added native bounded SNMPv2c system queries plus Net-SNMP-backed authenticated SNMPv3 LLDP/CDP table inspection.
- Added reverse-DNS/mDNS and bounded SSDP/UPnP discovery for stronger local naming evidence.
- Added top-talker evidence, capture-provider inventory and native Windows selected-host capture through built-in Microsoft Packet Monitor, with Npcap/Wireshark as an optional fallback.
- Added clickable destination-map pins with grouped application, executable, PID, direction, protocol, local/remote endpoint, state, organisation and approximate-location details.
- Added TCP loss, minimum/average/p95 latency and jitter measurement plus authorized TCP/UDP iPerf3 tests.
- Added on-demand CISA Known Exploited Vulnerabilities catalogue search with explicit version-verification warnings.
- Added persistent monitoring intervals, quiet hours, selected change rules, bounded local reports and optional HTTPS webhooks.
- Added a versioned operations JSON report and comprehensive contextual help for all new controls and limitations.

## 2.9.13 - 2026-11-12

- Added a comprehensive, searchable Help Centre covering every desktop workspace.
- Added a consistent contextual `? Help` button to all 15 main tabs, deep-linked to the relevant guide.
- Documented what each tool does, how its data is collected, why and when to use it, and how to interpret results.
- Added permission, accuracy, privacy, safety and platform-limit guidance alongside operational instructions.
- Added guide filtering, one-click copying, update access and offline availability.

## 2.9.12 - 2026-11-12

- Added a default-enabled **Include local IPv6** option to the normal network scan.
- Entered IPv4 targets and NDP-discovered IPv6 neighbours now run through one concurrent worker pool.
- Combined scans share live progress, cancellation, service discovery, history, filtering and export.
- IPv6 discovery failure no longer blocks the IPv4 portion of a combined scan.
- Combined targets remain deduplicated and bounded to 65,536 addresses.

## 2.9.11 - 2026-11-12

- Embedded Wi-Fi Analyzer, Packet Analysis, Web Security and Local AI directly in their top-level workspaces.
- Removed the redundant launcher-card-to-secondary-window interaction.
- Packet captures now replace the in-tab empty state with the full filter and byte-inspection workspace.
- Local AI session address, token visibility, pairing, Android scan and revocation controls now stay in the main window.
- Applied the dark interface styling to nested tabs, grouped panels and authorization controls.

## 2.9.10 - 2026-11-12

- Remove the redundant top-level Tools wrapper from the Windows interface.
- Promote Wi-Fi Analyzer, Packet Analysis, Web Security and Local AI to the main
  top tab bar while preserving their existing specialist workspaces.
- Update Windows navigation instructions and in-app help for the promoted tabs.

## Android 1.2.7 - 2026-11-11

- Put the `-30` to `-100 dBm` scale and channel-number ticks inside the Wi-Fi
  channel graph so they remain visible on phone layouts.
- Label the strongest curves with SSID, centre channel and advertised bandwidth,
  with a vertically scrollable full details list below the graph.
- Keep the signal-history dBm scale fixed while its two-hour timeline scrolls,
  and add real clock labels to the history axis.
- Remove an obsolete Android dashboard instrumentation assertion for a control
  that now lives on the dedicated LAN scan page.

## 2.9.9 - 2026-11-10

- Add scrollable Wi-Fi signal history with selectable 1–5 second sampling and
  bounded two-hour retention on Windows, Debian and Android.
- Add 2.4, 5 and 6 GHz channel-overlap graphs using measured RSSI and advertised
  HT/VHT or Android channel-width metadata.
- Show BSSID, channel, frequency and bandwidth in Wi-Fi inventories and exports,
  while labelling unavailable bandwidth instead of estimating it.
- Document Android radio-scan throttling and the new analysis views.

## 2.9.8 - 2026-11-09

- Stop hidden System Monitor work from blocking top-level tab navigation.
- Refresh the expensive process inventory every five seconds while its tab is
  visible, while retaining one-second live resource graphs.
- Remove the eager all-process CPU priming pass during application startup.

## 2.9.7 - 2026-11-09

- Rework the desktop dashboard into a denser operations view with separate live
  download and upload area charts, recent tool activity, and coverage rings.
- Derive host reachability and inventory completeness from actual scan results.
- Improve chart scaling, responsive resizing, short-history display, and labels.
- Refresh GitHub download links for the current Windows, Debian, and Android builds.

## 2.6.0 - 2026-10-20

- Add a Smart Home page for local discovery and control of supported TP-Link Kasa
  and Tapo plugs, bulbs, switches, and strips, including secure VPN-routed direct
  connections for remote use.
- Add a local Home Assistant controller that enumerates controllable entities,
  offers common activate/deactivate and brightness controls, and exposes a generic
  authenticated action runner for device-specific local functions.
- Add direct local adapters for Smart Life/Tuya devices using local keys, Shelly
  Gen1/Gen2+, Tasmota, WLED, and Philips Hue bridges, with provider-specific
  authentication, power, brightness, channel/datapoint selection, and advanced actions.
- Add bounded local IPv6 discovery on Windows and Debian using all-nodes multicast
  stimulation plus the operating system's NDP neighbour table, with scoped link-local
  scanning in the desktop app and the new `scan-local-ipv6` CLI command.

## 2.5.0 - 2026-09-20

- Rebuild the desktop dashboard around the supplied dark network overview: navigation, scan metrics, traffic chart, recent activity, favorite hosts, and system information.
- Use the current scan and saved favorites for dashboard counts; show real interface traffic rates instead of sample figures.
- Keep the dashboard usable in smaller windows with scrolling, and add psutil as a package dependency for traffic and adapter details.

## 2.4.1 - 2026-09-20

- Reject Windows ICMP unreachable messages sent by the local PC or a router so absent addresses are not marked Up.
- Ask the local gateway for reverse DNS names on its LAN when the configured public DNS server has no local records.

## 2.4.0 - 2026-09-20

- Add a dark desktop dashboard with direct access to scanning, diagnostics, favorites, packet analysis, and web auditing.
- Add built-in ping, traceroute, DNS and email-record lookup, connection listing, TLS inspection, and HTTP response inspection.
- Show host scan rows sooner by checking a bounded set of ports concurrently; report connection or ICMP response time rather than total scan time.
- Refresh each host row as hostname, manufacturer, and service evidence arrives; keep uncertain OS and model fields honest.
- Cache public IEEE MA-L, MA-M, and MA-S assignments for manufacturer lookup without sending device MAC addresses.
- Export discovered hosts as an SVG topology map.

## 2.3.1 - 2026-09-08

- Prevent background Windows interface, ping, and ARP probes from opening console windows.
- Report the quickest successful network probe time instead of the duration of the entire
  multi-port scan in the Latency column.
- Populate conservative device classifications during the initial scan instead of waiting
  for the later service-detail phase.

## 2.3.0 - 2026-09-07

- Add a self-contained Windows 10/11 x64 application and per-user Inno Setup installer.
- Add Windows network-interface discovery, ping, traceroute, ARP lookup, SMB, SSH,
  and Remote Desktop launchers.
- Store Windows AI keys in Windows Credential Manager through the maintained
  Python keyring backend.
- Select, verify, install, and relaunch platform-specific Windows update assets.
- Keep Linux raw capture, Network Security Monitor live capture, and passive
  monitor-mode Wi-Fi controls visibly Debian-only while retaining capture-file analysis.
- Add a pinned Windows build, smoke-test, checksum, artifact-provenance, and
  coordinated tagged-release workflow.

## 2.2.0 - 2026-09-07

- Add provider-isolated OpenAI, Gemini, and OpenRouter keyring settings.
- Retrieve live text-generation model choices with each supplier's native API.
- Add explicit, redacted AI evidence previews and eleven advisory analysis modes.
- Record bounded scan snapshots for change and address-capacity evidence.
- Add an adaptive low-noise profile driven by sustained connection timeout pressure.
- Flag multiple DHCP responders and conflicting same-SSID security advertisements for review.
- Require verified TLS for web-audit requests, strip every custom cross-origin header, and bound link queues.
- Bound PCAPNG blocks, interfaces, and sections; harden monitoring-file permissions and CLI retention.
- Gate tagged publishing on trusted-default-branch ancestry and protected GitHub environments.
- Expand Network Watch into a bidirectional, all-port Network Security Monitor with
  colour-coded scan, inbound-attempt, outbound-transfer, uncommon-port,
  clear-text-protocol, and DNS-anomaly indicators.
- Add AI-provider, privacy, history, model parsing, and adaptive-throttle tests.

## 2.1.2 - 2026-09-04

- Make the updater-helper ownership test independent of unpacked source-tree
  ownership so Debian source packages build reproducibly under non-root build
  users and current Debian Python.

## 2.1.1 - 2026-09-04

- Harden the automatic updater against package replacement races by installing
  only a root-owned staged copy that is revalidated after privilege escalation.
- Bound and validate GitHub release metadata, versions, assets, downloads, and
  Debian package identity before installation.
- Pin release workflow actions, reduce job permissions, and remove stale
  hard-coded package versions from Debian and public APT checks.
- Expand updater regression coverage and resolve Python correctness-lint issues.

## 2.1.0 - 2026-09-02

- Add conservative device type, operating system/version, model, and confidence
  profiling from credential-free manufacturer, service, HTTP, and banner facts.
- Add target exclusions and optional 5/15/30/60-minute recurring scans.
- Add a native bounded Web Security Audit with explicit authorization, same-host
  crawling, exclusions, allowed hosts, custom headers, TLS fingerprinting,
  configuration/session/form observations, and HTML/JSON reports.
- Keep credential-bearing custom headers on their original web origin, strip
  them from cross-origin links/redirects, and report TLS certificate validation.
- Add the `web-audit` CLI workflow and an honest Lansweeper/Acunetix capability
  matrix that distinguishes implemented defensive checks from deliberately
  excluded exploit automation and commercial platform functions.

## 2.0.0 - 2026-09-01

- Add Network Watch for bounded captures up to 24 hours with minute timelines,
  bidirectional conversations, device and DNS activity, protocol/service totals,
  TCP handshake timing, resets, retransmission/out-of-order estimates, baselines,
  findings, desktop alerts, custom alert rules, bookmarks, reports, and history.
- Add passive Airgorah-inspired Wi-Fi observation for compatible monitor-mode
  adapters: access points, channels, signal, security, clients, probe requests,
  and passive EAPOL presence. No deauthentication, injection, or password cracking.
- Add a safe Wireshark-style display-filter language for IPs and CIDRs, TCP/UDP
  ports, DNS, HTTP, TLS, ICMP, ARP, TCP flags, payload/frame length, comparisons,
  text matching, boolean combinations, 20 quick presets, and saved named filters.
- Centre the green scan progress bar in the main-window footer.
- Add CLI watch, deep capture analysis, display filtering, signed APT repository
  generation, and expanded regression and packaging checks.

## 1.2.0 - 2026-08-29

- Replace the optional Wireshark integration with a native Debian packet engine.
- Add bounded selected-host/service live capture through Linux raw sockets and a
  narrow PolicyKit-authorized helper while keeping the desktop process unprivileged.
- Add an in-app PCAP/PCAPNG viewer with IPv4/IPv6, ARP, TCP, UDP, DNS, ICMP,
  common IP protocol summaries, filtering, capture export, and byte previews.
- Add PCAP, PCAPNG, and gzip input bounds, secure output ownership checks, CLI
  capture controls, and packet-parser regression coverage.

## 1.1.0 - 2026-08-24

- Add optional Wireshark live capture for selected IPv4/IPv6 hosts and service ports.
- Add saved-capture opening with generated host and TCP-port display filters.
- Add Wireshark capture-interface discovery in both the desktop and CLI interfaces.
- Keep packet operations behind explicit user actions, bounded selections, validated
  inputs, fixed subprocess arguments, and Debian-managed capture permissions.

## 1.0.0 - 2026-08-21

- Completed the Debian 13 desktop workflow with Scan results and Favorites tabs,
  editable notes, MAC-first identity, current-interface and `/24` shortcuts.
- Hardened JSON/XML import validation and spreadsheet exports against untrusted
  network values and formula execution.
- Blocked SSH option injection and added safe Ping, Tracepath, Telnet, delayed
  shutdown/reboot, and abort-shutdown actions.
- Required GitHub's SHA-256 release digest, revalidated the package before the
  PolicyKit handoff, and retained automatic close/install/reopen behavior.
- Added original project artwork, Debian copyright/changelog/manual/AppStream
  metadata, and tag-driven Debian 13 test, package, smoke, checksum, and release CI.

## 0.5.2 - 2026-08-21

- Split scanning into a fast host/port phase followed by server-detail discovery.
- Populate the complete reachable-host table before HTTP, TLS, and banner probes begin.
- Add a flashing blue Please wait discovery indicator with completed/total progress.
- Keep the populated table usable during discovery and retain partial details when cancelled.
- Prompt for the remote SSH username before opening a terminal, pre-filled with
  the local or most recently used session username.
- Pass SSH destinations safely as `username@address`, including custom SSH ports.

## 0.5.1 - 2026-08-21

- Check the latest GitHub Release automatically after startup.
- Show a flashing update button only when a newer Debian package is available.
- Download the release with a size bound and published SHA-256 verification.
- Validate the downloaded Debian package name and version before installation.
- Close the running application, request administrator authorization through
  Debian PolicyKit, install the package, and reopen the application automatically.
- Add a manual Check for updates action to the Help window.

## 0.5.0 - 2026-08-21

- Add bounded, unauthenticated fingerprinting for already-open HTTP, HTTPS, SSH,
  FTP, SMTP, POP3, and IMAP services.
- Discover HTTP status, server software, powered-by header, content type, page
  title, redirects, authentication realm, TLS protocol/cipher, and safe greetings
  when the remote service exposes them.
- Add a third expandable table level beneath ports for named service metadata.
- Include detected server details in filtering, favorites, JSON/XML inventory,
  and CSV exports.
- Extend the built-in Help centre with fingerprinting behavior and safety limits.

## 0.4.0 - 2026-08-20

- Add a blue desktop colour system with clear action and danger states.
- Alternate inventory rows between white and light blue for readability.
- Make every host expandable, with a child row for each detected TCP port and service.
- Persist port numbers in JSON/XML models and include them in CSV/XML interchange.
- Make supported service rows clickable by mouse, keyboard, context menu, and links below the table.
- Add copy-detail and expand/collapse-all table actions.
- Add scan, cancel, filter, import, export, and copy keyboard shortcuts.
- Add an illustrated in-app help centre covering every major workflow.
- Display the synchronized application version in the main-window footer.
- Expand the normal scan preset with common mail, database, admin, alternate-web, printer, and storage ports.
- Add right-click common, web/application, and all-65,535-TCP-port scan presets with workload confirmation.
- Use bounded port concurrency for full-port scans and preserve non-default ports in service launch URLs.

## 0.3.1 - 2026-08-20

- Integrate active-interface subnet presets into the desktop scanner.
- Add desktop JSON/XML inventory import and XML export controls.
- Automatically merge successful scans into existing favorites by stable device identity.
- Add a dedicated favorites refresh workflow.
- Add confirmed, asynchronous SSH shutdown and reboot controls with per-host failures.
- Document the complete desktop workflow and remote-access prerequisites.

## 0.3.0 - 2026-08-20

- Preserve saved-device notes while refreshing IP addresses and observations by MAC identity.
- Add bounded JSON and XML inventory import and XML inventory export.
- Write the favourites database atomically to protect it from interrupted saves.
- Discover every active IPv4 subnet and its Wake-on-LAN broadcast address.
- Add non-interactive SSH shutdown and reboot operations without credential storage.
- Expand regression coverage for device merging, XML interchange, network discovery, and SSH argument safety.

## 0.2.1 - 2026-08-18

- Fix desktop web launch actions and add copyright details.
