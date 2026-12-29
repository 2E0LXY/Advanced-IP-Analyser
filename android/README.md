# Advanced IP Analyser for Android

Native Android companion for Advanced IP Analyser, built with Kotlin and Jetpack Compose.

## Included in Android 1.2.8

- New Cyber Platform home dashboard: local-first severity counts, LAN TCP service exposure, device review queue and historical asset trends.
- Switch between Cyber Platform and the previous Network Dashboard without losing any existing tools.
- Reuses local inventory history; flags older results as saved snapshots rather than live measurements.
- No CVE or Internet-exposure claims without supporting evidence; no automatic uploads, network modifications or router changes.

## Features retained from Android 1.2.7

- modern dashboard matching the desktop application's dark network-tool interface;
- current local IPv4 address, gateway, interface, Wi-Fi name and network prefix;
- bounded LAN discovery across the active subnet, capped at the phone's local `/22`;
- response-time measurement and common TCP service checks;
- neighbour-table discovery for devices that do not answer ping or common ports;
- tap-to-open access to the best web or remote service found on a LAN device;
- nearby Wi-Fi names, BSSIDs, measured dBm, channels, advertised bandwidth and security review;
- list, scrollable two-hour signal-history, and 2.4/5/6 GHz channel-overlap views with a 1–5 second requested refresh;
- fixed dBm scales, clock labels, channel-number grids, SSID labels and advertised-width labels on the Wi-Fi charts;
- user-approved connection to a selected nearby Wi-Fi network;
- ping/reachability, DNS, common-port and HTTP response diagnostics; and
- real UDP latency benchmarking for 36 public DNS resolvers, with five-round
  average, jitter, timeout and validated-reply results;
- device storage used and free-space reporting on the dashboard;
- custom TCP ranges, traceroute, connection inspection, TLS certificate and email-security checks;
- Wake-on-LAN, SSH command execution and SFTP directory inspection;
- local TP-Link/Kasa discovery and power control;
- favorites, retained scan history, CSV/JSON export and SVG topology export;
- persistent, revocable desktop pairing with signed two-way LAN scan requests;
- an opt-in local-VPN DNS monitor showing queries, requesting app where Android exposes it,
  resolver, returned addresses, destination region and an approximate map; and
- explicit Android permission prompts for nearby Wi-Fi results.

Android does not give ordinary applications access to other devices' MAC addresses,
saved Wi-Fi passwords, monitor-mode packet capture, raw ICMP sockets, or unrestricted
background Wi-Fi scanning. The app explains these platform limits instead of showing
invented values.

Android can throttle active Wi-Fi scans. The analyser still samples on the selected
1–5 second schedule, but may repeat Android's most recent radio result until the
system permits another scan.

Encrypted DNS-over-HTTPS traffic is not visible to the DNS monitor. App attribution can
also be hidden by Android or by the app issuing the request. Public answer addresses are
sent to `ipwho.is` only while the user has enabled DNS monitoring so that the app can show
a country/region label.

## Room survey (Wi-Fi heatmap)

Open **Wi-Fi**, then **Room survey**.

1. Scan for hotspots and choose the network to map. All access points with that name count.
   Set your step length (default 0.70 m) and name the room.
2. Stand in a corner and press **Start**. Hold the phone flat, pointing the way you walk, and
   walk around the edge. The room closes when you get back to the start, or press **Close room**.
3. Check the outline. Tap a wall length and type the real one to rescale the whole survey,
   then press **Use this room**.
4. Walk around inside. **Next room** and **Complete** are available after three readings and
   are highlighted at about 60% coverage.
5. For another room, walk to one of its corners and press **Start**. **Complete** shows the
   heatmap; grey hatching means nothing was measured within 3 m.

Limits:

- GPS is usually 5–20 m out indoors, so it only tags roughly where the survey was. Rooms are
  drawn from step counting and phone direction, so shapes and positions are approximate.
- Right-angled rooms are squared up. Walk at an even pace and keep the phone pointing forwards.
- On the connected network the signal is read every second. For any other network Android
  limits scanning, so pause about 30 seconds at each spot.
- Keep the app in the foreground. If it is interrupted, stand at the marked corner to
  re-align before continuing.
- Surveys stay in the app's private storage. GPS coordinates are left out of shared files
  unless you tick the box.

## Build

Install JDK 17 and Android SDK 36, then run:

```powershell
cd android
.\gradlew.bat test assembleDebug
```

The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`.
