<p align="left">
  <img src="docs/icon.png" width="76" alt="Wirefish icon" />
</p>

# Wirefish

**Wireshark for Dummies** — a native macOS SwiftUI app that wraps your locally installed Wireshark (`dumpcap`, `tshark`, and `sharkd`) with a friendly UI, **Activity Stories**, and an instant **Offline Explain Balloon (`?`)**.

![Wirefish native macOS UI showing live capture, Activity Stories, Explain Balloon, and Wireshark Protocol Tree](docs/screenshot.jpg)

## Download

- **[Download Wirefish v0.6.0 (.dmg)](https://github.com/jpferreria/wirefish/releases/download/v0.6.0/Wirefish-0.6.0.dmg)**
- [View all GitHub Releases](https://github.com/jpferreria/wirefish/releases)

Open the `.dmg` and drag **Wirefish** into **Applications**. Requires macOS 14+ and local Wireshark CLI tools (`brew install wireshark`).

## Key Features

- **Zero Bundling**: Uses your existing Homebrew / Wireshark.app binaries (`dumpcap`, `tshark`, `sharkd`).
- **Instant Offline Explain Balloon (`?`)**: Click `?` on any Activity Story, app card, packet row, service port, or raw Wireshark protocol field to get:
  1. A plain-English **TL;DR** + Health Badge
  2. Context-aware root-cause details (retransmission loss %, reset counts, duplicate ACKs) & beginner analogy
  3. An expandable **"Learn the Wireshark term"** disclosure + one-click targeted filter
- **Smart Local IPv6 & Device Naming**: Automatically detects your Mac's IPv4/IPv6 addresses, default gateways, and Ethernet vendor prefixes so flows read like `Your Mac → api.github.com` or `Your Router (Huawei)`.
- **Activity Stories, By App, LAN Devices, AI Trace & Packet List**: Switch between grouped conversations (`⌘1`), a **By App** view with native macOS app icons (`⌘2`), a **LAN Devices** map (`⌘3`), an **AI Trace** audit view (`⌘4`), and a simplified packet table (`⌘5`).
- **Interactive Traffic Timeline & Latency Waterfall**: Drag across the live traffic/problem sparkline to zoom into spikes, and inspect visual `DNS → TCP Connect → TLS Handshake → First Reply` waterfalls inside the Inspector.
- **1-Click Diagnostic Playbooks**: Instant shortcuts for *Why is my internet slow?*, *Why did a connection fail?*, *What's on my Wi-Fi?*, and *Check for unencrypted leaks*.
- **Optional AI Deep Diagnosis (Privacy-First)**: Connect local **Ollama**, **Gemini API**, or any **OpenAI-compatible** endpoint (keys stored in macOS Keychain) with a mandatory **Redaction Preview** that strips payloads, headers, query values, and optionally anonymizes IPv4/IPv6 before anything is sent.
- **Guided HTTPS Inspection (`SSLKEYLOGFILE`)**: Launch an isolated browser session or copy a `curl` command to decrypt your own local HTTPS traffic in `tshark` & `sharkd` without a MITM proxy.
- **Ring Buffer & Auto-Stop Triggers**: Cap memory packet counts and capture file size on disk, and auto-pause live capture on TCP Reset, HTTP 5xx, High-Risk Security Alert, or packet limit.
- **Packet Bookmarks & `.pcapng` Notes**: Pin and annotate packets using `sharkd` comments, persisted natively into exported `.pcapng` files via `editcap`.
- **Selectable Learning Scenarios**: Five built-in `.pcap` scenarios (*All-in-One Guided Tour*, *Flaky Wi-Fi & Packet Loss*, *Blocked Port & Port Scan*, *Unencrypted Login Risk*, *AI & MCP Agent Trace*).
- **macOS Menu Bar Mini-Monitor**: Live capture status, unread alert badge, quick Start/Stop, recent alerts, and scenario shortcuts right from the menu bar.
- **AI & MCP Connection Tracing (`⌘4`)**: Dual Wi-Fi + Localhost (`en0 + lo0`) capture, MCP subprocess attribution, Ollama outbound watchdog alerts (Low for official registries, High for unexpected external hosts), an optional loopback-only **Local AI Trace Proxy** (`127.0.0.1:8899`) for Gemini/OpenAI/Anthropic/Ollama model & tool-call inspection without logging API keys, and a built-in **AI & MCP Agent Trace** demo.
- **In-App Live Capture Authorization**: Enable macOS `/dev/bpf` permissions directly from Wirefish via the native Touch ID / administrator password dialog — no Terminal required.
- **Activity Diagrams & Export**: Turn any selected activity or filtered view into a **Sequence Diagram**, **Network Topology**, or **App-to-Host Flow**, and export locally as **2× PNG**, **vector PDF**, or **Mermaid** (`.mmd` / Markdown block) with optional IP anonymization, packet bookmark notes, and embedded Mermaid diagrams in incident reports.
- **Export & Shareable Incident Reports**: Save full or filtered `.pcapng` captures (`⌘S` / `⇧⌘S`) and copy plain-English or IP-anonymized Markdown incident reports.
- **Suspicious Activity Alerts & macOS Notifications**: Offline live-capture detector for plaintext credentials, ARP spoofing, port scans, risky legacy ports, direct-to-IP connections, suspicious DNS patterns, and large background uploads — with Alert Bell history, toast banners, **Trust / Ignore** allowlists, sensitivity presets (`Quiet` / `Balanced` / `Strict`), and default macOS notification sound (toggleable to silent visual banners).
- **Interactive Demo Capture**: Built-in `.pcap` generator lets you explore ARP, DNS, HTTPS/TLS 1.3, unencrypted HTTP, `NXDOMAIN`, TCP Retransmissions, TCP `RST`, and Ping with zero root privileges.
- **Under the Hood**: Full `sharkd` JSON-RPC 2.0 protocol tree, hex byte highlighting, TCP/HTTP stream reconstruction ("Read Conversation"), and validated Wireshark display filters with live autocomplete.

## Requirements

- macOS 14+ (Apple Silicon / Intel) with Swift 6 (`swift` CLI or Xcode)
- Local Wireshark CLI tools (`dumpcap`, `tshark`, `sharkd`) installed via Homebrew or Wireshark.app:
  ```bash
  brew install wireshark
  ```

## Running & Testing

```bash
# If using Apple Command Line Tools without full Xcode (macOS 26.5 SDK avoids SwiftUIMacros):
export SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk

# Run unit & live Wireshark integration tests
swift test -Xswiftc -load-plugin-library -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib

# Launch the native macOS app
swift run Wirefish

# Build standalone dist/Wirefish.app bundle (auto-selects MacOSX26.5.sdk when Xcode is absent)
chmod +x scripts/build-app.sh
./scripts/build-app.sh
open dist/Wirefish.app

# Package a distributable .dmg in dist/Wirefish-0.6.0.dmg
chmod +x scripts/build-dmg.sh
./scripts/build-dmg.sh
```

## Enabling Live Wi-Fi / Ethernet Capture on macOS

If `/dev/bpf0` is restricted to `root:wheel`, Wirefish can still open `.pcap`/`.pcapng` files and run the Interactive Demo immediately. To enable live interface capture without running Wirefish as root:

```bash
# If Wireshark's ChmodBPF is already installed, apply immediately:
sudo "/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF"

# And register the LaunchDaemon so permissions persist across reboots:
sudo launchctl bootstrap system /Library/LaunchDaemons/org.wireshark.ChmodBPF.plist

# Or install ChmodBPF via Homebrew if not present:
brew install --cask wireshark-chmodbpf
```

## Architecture

- `WirefishCore`: Cross-platform-ready core library containing `WiresharkToolchain`, `SharkdClient` (JSON-RPC 2.0 over `sharkd -`), `TsharkFieldExtractor`, `LiveCaptureManager` (`dumpcap` -> temp `.pcapng` + `tshark` stream), `FlowGrouper`, `OfflineExplanationEngine` (`knowledge_base.json`), and `DemoPcapGenerator`.
- `Wirefish`: Native macOS SwiftUI application (`AppState`, `StartView`, `ActivityStoriesView`, `PacketListView`, `InspectorDrawerView`, `ExplainBalloonView`, `FollowStreamSheet`, `SetupSheetView`).
