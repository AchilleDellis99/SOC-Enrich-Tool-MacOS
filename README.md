# 🛡️ SOC Enrich Tool for macOS

**IOC enrichment and phishing triage, one keystroke away.**
A native macOS menu bar app for SOC analysts, threat hunters and DFIR teams: paste an IP, domain, URL, hash or a whole suspicious email, and get a verdict from dozens of threat intelligence sources in seconds.

[![Release](https://img.shields.io/github/v/release/AchilleDellis99/SOC-Enrich-Tool-MacOS?label=release&color=purple)](https://github.com/AchilleDellis99/SOC-Enrich-Tool-MacOS/releases/latest)
[![CI](https://github.com/AchilleDellis99/SOC-Enrich-Tool-MacOS/actions/workflows/ci.yml/badge.svg)](https://github.com/AchilleDellis99/SOC-Enrich-Tool-MacOS/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/macOS-13%2B-lightgrey?logo=apple)
![Swift](https://img.shields.io/badge/Swift-SwiftUI-orange?logo=swift)
![Languages](https://img.shields.io/badge/languages-13-green)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**[⬇️ Download the latest DMG](https://github.com/AchilleDellis99/SOC-Enrich-Tool-MacOS/releases/latest)** · Free and open source · No account, no telemetry

![SOC Enrich Tool menu bar](docs/screenshots/menubar.png)

![IOC Analyzer](docs/screenshots/ioc-analyzer.png)

---

## Why

Triage means doing the same thing dozens of times a day: copy an indicator, open VirusTotal, AbuseIPDB, OTX and a few more tabs, read them, decide. With a suspicious email you also have to dig through the headers, check SPF/DKIM/DMARC, find the originating IP and hash the attachments.

SOC Enrich Tool does all of that from the menu bar. You get a single verdict with the evidence behind it, and a Markdown report you can paste into the ticket.

---

## Features

### ⚡ Quick verdict from the menu bar
- Click the shield icon, paste an indicator and press **⏎**: the verdict appears right in the popover, with the most relevant sources.
- **Details** opens the full IOC Analyzer on the same results.
- The **IP / Domain / Hash / MX / ASN** buttons list the matching lookup services: open one at a time, or **Open all** to pivot in your default browser.

### 🔍 IOC Analyzer
- Queries free APIs directly (no key needed) and, if you add keys, VirusTotal, AbuseIPDB and AlienVault OTX.
- **Honest verdicts**: a failed source is shown as *Error*, missing data as *Unknown*. Context such as geolocation or DNS never counts as "Clean".
- Domain age via RDAP (domains registered in the last 30 days are flagged), Shodan InternetDB ports, CVEs and tags, ThreatFox, URLhaus and MalwareBazaar.
- Results are cached for 6 hours, so re-checking an indicator does not spend API quota.
- Dashboard and history are shared with the menu bar.

### ✉️ Email analyzer
Drop a `.eml` file, or paste Gmail's *Show original*, to get a phishing triage report:
- **SPF / DKIM / DMARC** results, the **Received path** from origin to mailbox, and the **originating IP**.
- **Phishing signals**:
  - a brand impersonated in the display name;
  - Reply-To pointing to another domain;
  - link text that doesn't match its destination;
  - links to raw IPs or URL shorteners;
  - dangerous or double-extension attachments (`invoice.pdf.exe`);
  - pressure wording in the subject.
- **Attachment SHA-256** hashes and every link, shown defanged.
- **Analyze IOCs** sends the originating IP, sender, hashes and links to bulk analysis in one click. **Copy report** produces a Markdown triage note.
- Parsing is 100% local: nothing leaves your Mac until you choose to analyze the IOCs.

### 📨 Bulk analysis
- Paste a threat report, logs or any text: every IOC is extracted, refanged and de-duplicated.
- File names, abbreviations and bare numbers are ignored.
- Analyze up to 100 indicators in a row, paced for free-tier rate limits.
- Export a **Markdown or CSV report** with **defanged** values, ready for tickets and chats.

### ⌨️ Works from any app
- **Global shortcut** (default **⌃⌥⌘E**, configurable or off): analyzes whatever is on the clipboard. One IOC is analyzed immediately, text with several IOCs opens Bulk, and a raw email opens the Email analyzer.
- **Services menu**: select text anywhere → right-click → *Services → Enrich with SOC Enrich Tool*.
- **Open at login**, **13 languages**, IOC history with CSV/JSON export.

---

## Supported indicators

Paste them as they come: defanged values (`hxxps://evil[.]com`, `1.2.3[.]4`, `user[@]domain[.]com`) are refanged automatically.

| Type | Examples | Looked up as |
|------|----------|--------------|
| IP address | `8.8.8.8`, `2001:4860:4860::8888` | IPv4 / IPv6 |
| Domain | `example.com`, `evil[.]com` | Domain |
| URL | `hxxps://evil[.]com/login?x=1` | Its host (domain or IP) |
| File hash | MD5, SHA-1, SHA-256 | Hash |
| ASN | `AS15169`, `15169` | ASN number |
| Email | `user@example.it` | Its domain, for MX/SPF/DMARC |

---

## Intelligence sources

**Queried directly by the IOC Analyzer**

| Without API key | With a free API key |
|-----------------|---------------------|
| IPInfo · HackerTarget · Google DNS · RDAP · Shodan InternetDB · RIPEstat | VirusTotal · AbuseIPDB · AlienVault OTX |
| URLhaus · MalwareBazaar · ThreatFox *(abuse.ch Auth-Key recommended)* | |

API keys are stored in the **macOS Keychain**.

**51 lookup services for browser pivoting from the menu bar** (each can be enabled or disabled):

| Category | Services |
|----------|----------|
| **IP** (15) | VirusTotal, AlienVault OTX, GreyNoise, AbuseIPDB, IPInfo, Shodan, Censys, Cisco Talos, IBM X-Force, Pulsedive, IPVoid, ThreatMiner, ThreatCrowd¹, ThreatHunter¹, Spamhaus¹ |
| **Domain** (12) | VirusTotal, AlienVault OTX, URLScan.io, GreyNoise, Cisco Talos, IBM X-Force, Pulsedive, WHOIS, ThreatMiner, SecurityTrails, ThreatCrowd¹, DNSDumpster¹ |
| **File hash** (10) | VirusTotal, MalwareBazaar, Hybrid Analysis, ANY.RUN, MetaDefender, ThreatMiner, Kaspersky OpenTIP, Joe Sandbox², ReversingLabs², Intezer² |
| **ASN** (8) | IPInfo, Hurricane Electric BGP, BGPView, PeeringDB, RIPEstat, BGP.Tools, Robtex, UltraTools¹ |
| **Email / MX** (6) | MXToolbox MX / SPF / DMARC, Dmarcian¹, Email Checker¹, Hunter.io² |

¹ disabled by default · ² requires an account

---

## How verdicts work

| State | Meaning | Counts toward the verdict |
|-------|---------|---------------------------|
| 🔴 Malicious / 🟠 Suspicious | Reputation evidence against the indicator | Yes |
| 🟢 Clean | A reputation source vouches for it | Yes |
| ❔ Unknown | Not found / no data | No |
| ℹ️ Info | Context only: geolocation, ASN, DNS, heuristics without findings | No |
| ⛔ Error | The query failed (network, rate limit, missing key) | No, and it is shown |

The overall verdict is the worst reputation verdict. When no source returns one, the verdict is **Unknown**, never "Clean": absence of evidence is not evidence of safety.

---

## Privacy & OPSEC

- **Menu bar lookups** only open the services you pick, in your default browser.
- **The IOC Analyzer** sends the analyzed value to the sources listed above. Don't analyze internal hostnames or sensitive values.
- **Email parsing** happens entirely on your Mac.
- **Short URLs are not resolved by default**: following redirects would contact a possibly attacker-controlled server from your IP. You can enable it in the API Keys settings.
- **No telemetry**. The app is sandboxed, and API keys live in the Keychain.

---

## Installation

### Download (recommended)
1. Download `SOC-Enrich-Tool-vX.Y.Z.dmg` from **[Releases](https://github.com/AchilleDellis99/SOC-Enrich-Tool-MacOS/releases/latest)**.
2. Open it and drag **SOC** to **Applications**.
3. The app is open source but **not notarized by Apple**, so macOS blocks the first launch. Open **System Settings → Privacy & Security** and click **Open Anyway**. Alternatively, run:
   ```bash
   xattr -dr com.apple.quarantine /Applications/SOC.app
   ```
4. Look for the 🛡️ shield in the **menu bar**. The app has no Dock icon until you open the IOC Analyzer.

Each DMG is built by GitHub Actions from the tagged source and published with a SHA-256 checksum.

### Build from source
Requires Xcode 15 or later.
```bash
git clone https://github.com/AchilleDellis99/SOC-Enrich-Tool-MacOS.git
cd SOC-Enrich-Tool-MacOS
open SOC.xcodeproj
```
Select the **SOC** scheme and **My Mac**, then press **⌘R**. Run the unit tests with **⌘U**, or from the terminal:
```bash
xcodebuild test -project SOC.xcodeproj -scheme SOC -destination 'platform=macOS'
```

---

## Project structure

```
SOC/                     App sources (SwiftUI + AppKit)
├── SOCApp.swift           Menu bar app, popover, global shortcut, Services menu
├── LookupView.swift       Menu bar popover: quick verdict, service picker, settings
├── IOCAnalyzerView.swift  IOC Analyzer window, analysis engine, cache, API keys
├── BulkAnalysisView.swift Bulk extraction, analysis and reports
├── EmailAnalysis.swift    .eml parser and phishing signals (unit tested)
├── EmailAnalysisView.swift
├── IOCValidation.swift    IOC detection, refang/defang, extraction (unit tested)
├── Resolvers.swift        Lookup services and URL building
└── QuickActions.swift     Router, hotkey, Services provider, open at login
SOCTests/                Unit tests
.github/workflows/       CI (build + tests) and DMG release
```

---

## Contributing

Issues and pull requests are welcome. Every push and pull request is built and tested on macOS by GitHub Actions.

## License

[MIT](LICENSE). Use it at your own risk: verdicts aggregate third-party data and support an analyst's judgment, they don't replace it.
