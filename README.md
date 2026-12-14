# 🛡️ SOC Enrich Tool for macOS

![Swift](https://img.shields.io/badge/Swift-5.10-orange?logo=swift)
![Platform](https://img.shields.io/badge/platform-macOS-lightgrey?logo=apple)
![License](https://img.shields.io/badge/license-MIT-blue)
![Status](https://img.shields.io/badge/status-active-success)
![Version](https://img.shields.io/badge/version-4.0-purple)
![Languages](https://img.shields.io/badge/languages-13-green)

**SOC Enrich Tool** is an advanced, open-source macOS application designed for **SOC analysts, threat hunters, DFIR teams, and cybersecurity professionals**.

It provides fast and reliable **IOC enrichment** by combining open-source intelligence, heuristic analysis, and optional API-based services in a privacy-friendly and fully sandboxed macOS environment.

Starting from **v3.0.1**, SOC Enrich Tool adopts a **dual-application architecture**:

- 🪟 A **menu bar application** for instant lookups and rapid IOC triage
- 🖥️ A **traditional macOS application (IOC Analyzer)** for deep analysis, dashboards, and correlation

By clicking **“Open IOC Analyzer”**(Traditional macOS application) from the menu bar app, a full-featured macOS application is launched, sharing **history, dashboards, preferences, and intelligence sources** with the menu bar app.

The IOC Analyzer introduces:
- 🧠 **Local heuristic analysis** (no API keys required)
- 🔗 **Hybrid API / no-API intelligence support** (OTX, VirusTotal, AbuseIPDB, and more)
- 📊 **Dashboards and correlation views**
- 🕓 **Unified history and shared state** across both applications

SOC Enrich Tool is designed to bridge **rapid triage** and **deep investigation**, allowing analysts to move seamlessly from quick lookups to advanced IOC analysis within a single macOS ecosystem.

![SOC Enrich Tool Screenshot](docs/screenshots/menubar.png)

![IOC Analyzer Analysis](docs/screenshots/ioc-analyzer.png)


---

## ✨ What's new in v4.0

- 📨 **Bulk IOC extraction** — Paste a suspicious email, a threat report or raw logs: every IOC is extracted (defanged ones too), de-duplicated, analyzed in one go and exported as a **Markdown or CSV report** with defanged values, ready for your ticket.
- ⌨️ **Analyze from anywhere** — Copy an IOC (or a whole email) in any app and press **⌃⌥⌘E**, or select text → right-click → **Services → Enrich with SOC Enrich Tool**.
- ✉️ **Email analyzer** — Drop a suspicious `.eml` (or paste Gmail's *Show original*): SPF/DKIM/DMARC, Received path and originating IP, phishing signals (brand impersonation, Reply-To mismatch, deceptive links, dangerous attachments) and attachment SHA-256 hashes, with one click to analyze every IOC in bulk.
- 🆓 **More intelligence without API keys** — Domain age via RDAP (newly registered domains are flagged), Shodan InternetDB (open ports, known CVEs, malicious tags) and ThreatFox (malware families and C2s).

---

## 🚀 Features

- ⚡ **Instant Lookups** — Press ⏎ in the menu bar for a **quick verdict right in the popover** (top sources included, no browser tabs); *Details* opens the full IOC Analyzer with the same results. The type buttons list the services so you open only the ones you need, or all of them with **Open all**.
- 🧠 **Auto Data Recognition** — Detects IPv4/IPv6, domains, URLs, MD5/SHA-1/SHA-256 hashes, ASNs and email addresses.
- 🩹 **Defanged IOC support** — Paste IOCs straight from reports: `hxxps://evil[.]com/path`, `1.2.3[.]4`, `user[@]domain[.]com`.
- 📋 **Smart Clipboard Fill** — Auto-fills input with your last copied IOC (only when the clipboard contains a valid IOC).
- 🌍 **13 Languages Supported** — English, Italian, German, French, Spanish, Chinese, Japanese, and more.
- 🧾 **IOC History + Export** — Export your full history as **CSV** or **JSON** (⌘C / ⌘V on any file).
- 🧩 **Service Management** — Enable/disable individual intelligence sources.
- 🔗 **51 Intelligence Services** — IP, Domain, Hash, ASN, Email/MX.
- 🪟 **Minimal UI** — Lives in the macOS menu bar, SwiftUI + AppKit.
- 🔒 **Privacy-Aware** — Sandboxed, no tracking, API keys stored in the macOS Keychain. See [Privacy & OPSEC](#-privacy--opsec) for what is sent where.

---

## 📥 Input Format

Paste the IOC as you have it: the tool normalizes it before looking it up.

| Input | Treated as | Value sent to services |
|-------|-----------|------------------------|
| `8.8.8.8`, `8.8.8[.]8`, `2001:4860::8888` | IP | the IP |
| `example.com`, `example[.]com` | Domain | the domain |
| `hxxps://evil[.]com/login?x=1` | URL → Domain | `evil.com` |
| `http://1.2.3.4:8080/payload` | URL → IP | `1.2.3.4` |
| MD5 / SHA-1 / SHA-256 | Hash | the hash (lowercase) |
| `AS15169` or `15169` | ASN | `15169` |
| `user@example.it` | Email | `example.it` for MX/SPF/DMARC lookups |

From the menu bar you can also force a lookup type with the buttons (e.g. enter `example.it` and press **MX** to check its mail records).

---

## 🧩 Supported Lookup Types

| Artifact Type | Example | Description |
|----------------|----------|-------------|
| **IP Address** | `8.8.8.8` | Reputation, OSINT, geolocation |
| **Domain / FQDN** | `example.com` | Threat intelligence & WHOIS |
| **URL** | `hxxps://evil[.]com/a` | Looked up by host (domain or IP) |
| **File Hash** | MD5 / SHA-1 / SHA-256 | Malware analysis lookup |
| **ASN** | `15169` | Routing & reputation data |
| **Email / MX** | `example.it` or `user@example.it` | MX/SPF/DMARC retrieval |

---

# 🔗 Intelligence Sources (51 Total)

## 🧭 IP Address Lookups (15 services)
✅ VirusTotal  
✅ AlienVault OTX  
✅ GreyNoise  
✅ AbuseIPDB  
✅ IPInfo  
✅ Shodan  
✅ Censys  
🔲 ThreatCrowd *(offline, disabled by default)*  
✅ Cisco Talos  
✅ IBM X-Force  
✅ Pulsedive  
✅ IPVoid  
✅ ThreatMiner  
🔲 ThreatHunter *(disabled by default)*  
🔲 Spamhaus *(disabled by default)*  

---

## 🌐 Domain Lookups (12 services)
✅ VirusTotal  
✅ AlienVault OTX  
✅ URLScan.io  
✅ GreyNoise  
🔲 ThreatCrowd *(offline, disabled by default)*  
✅ Cisco Talos  
✅ IBM X-Force  
✅ Pulsedive  
✅ WHOIS lookup  
✅ ThreatMiner  
✅ SecurityTrails  
🔲 DNSDumpster *(disabled by default)*  

---

## 🧬 File Hash Lookups — MD5 / SHA-1 / SHA-256 (10 services)
✅ VirusTotal  
✅ MalwareBazaar  
✅ Hybrid Analysis  
✅ ANY.RUN  
✅ MetaDefender  
✅ ThreatMiner  
✅ Kaspersky Opentip  
🔲 Joe Sandbox *(requires account)*  
🔲 ReversingLabs *(requires account)*  
🔲 Intezer *(requires account)*  

---

## 🛰️ ASN Lookups (8 services)
✅ IPInfo ASN  
✅ Hurricane Electric BGP  
✅ BGPView  
✅ PeeringDB  
✅ RIPE Stat  
✅ BGP.Tools  
✅ Robtex ASN  
🔲 UltraTools ASN *(disabled by default)*  

---

## ✉️ Email / MX Lookups (6 services)
✅ MXToolbox MX  
✅ MXToolbox SPF  
✅ MXToolbox DMARC  
🔲 Dmarcian *(disabled by default)*  
🔲 Email Checker *(disabled by default)*  
🔲 Hunter.io *(requires account)*  

---

## 📨 Bulk Analysis

Open the IOC Analyzer → **Bulk** tab, paste any text and press **Extract IOCs**.

- Extracts IPs, domains, URLs, MD5/SHA-1/SHA-256 hashes, emails and `AS`-prefixed ASNs, refanging `hxxp`, `[.]`, `[@]`.
- Ignores the usual noise: file names (`invoice.pdf`, `node.js`), abbreviations (`e.g.`), bare numbers.
- Up to 100 IOCs per batch, analyzed one at a time with a short pause to respect free API rate limits.
- **Export**: Markdown (summary table + per-source details) or CSV, copied to the clipboard or saved to a file. IOC values are **defanged** so the report is safe to paste in tickets and chats.

## ✉️ Email Analysis

Open the IOC Analyzer → **Email** tab and drop a `.eml` file, choose it, or paste the raw source.

| Mail client | How to get the original |
|-------------|-------------------------|
| Apple Mail | File → Save As → *Raw Message Source* (`.eml`) |
| Outlook (Mac) | Drag the message to Finder, or File → Save As `.eml` |
| Gmail | ⋮ → *Show original* → copy, then **Paste source** |

The report shows:

- **Authentication**: SPF, DKIM, DMARC results from the receiving server.
- **Received path** from origin to your mailbox, with the **originating IP** (first public hop).
- **Signals**: display-name brand impersonation, spoofed address in the display name, Reply-To / Return-Path on other domains, link text that does not match its destination, links to raw IPs or shorteners, dangerous or double-extension attachments, archives, pressure wording.
- **Attachments** with SHA-256, **links** (shown defanged).
- **Analyze IOCs**: sends originating IP, sender, attachment hashes and links to the Bulk tab and starts the analysis. **Copy report** puts a defanged Markdown triage note on the clipboard.

Parsing happens locally: nothing leaves your Mac until you analyze the IOCs. Outlook `.msg` files are not supported (save as `.eml`).

## ⌨️ Quick Actions

| Action | How |
|--------|-----|
| Analyze the clipboard | **⌃⌥⌘E** anywhere (configurable in the menu bar popover, or off), or menu bar icon → right-click → *Analyze Clipboard* |
| Analyze selected text | Select text in any app → right-click → **Services → Enrich with SOC Enrich Tool** |

One IOC is analyzed immediately, text with several IOCs opens the Bulk tab, and a raw email opens the Email tab.
**Open at login** can be enabled from the menu bar popover.
The Services entry may need to be enabled once in *System Settings → Keyboard → Keyboard Shortcuts → Services*.

---

## 🧠 IOC Analyzer: How Verdicts Work

Each source returns one of these states:

| State | Meaning | Affects overall verdict |
|-------|---------|-------------------------|
| 🔴 Malicious / 🟠 Suspicious | Reputation evidence against the IOC | Yes |
| 🟢 Clean | A reputation source (VirusTotal, AbuseIPDB, OTX allowlist) vouches for it | Yes |
| ❔ Unknown | Not found / no data (e.g. not listed in URLhaus) | No |
| ℹ️ Info | Context only: geolocation, ASN, DNS, heuristics without findings | No |
| ⛔ Error | The query failed (network, rate limit, missing/invalid key) | No, and it is shown |

Free sources used without any key: IPInfo, HackerTarget, Google DNS, **RDAP** (domain age: registered < 30 days ago → Suspicious),
**Shodan InternetDB** (ports, CVEs; `c2`/`malware`/`compromised` tags → Malicious) and RIPEstat.

Results are **cached for 6 hours** (in memory, only when every source answered), so re-analyzing an IOC, in single or bulk mode,
does not spend API quota. *Refresh* forces new queries; *Clear cache* is in the API Keys sheet.

The overall verdict is the worst reputation verdict. If no source returned one, it is **Unknown**, never "Clean":
absence of evidence is not evidence of safety.

### API keys

Optional keys (all have free tiers) are configured under **API Keys** in the IOC Analyzer and stored in the **macOS Keychain**
(keys saved in plain text by older versions are migrated automatically):

- VirusTotal, AbuseIPDB, AlienVault OTX
- abuse.ch **Auth-Key** (free at [auth.abuse.ch](https://auth.abuse.ch/)) for URLhaus, MalwareBazaar and ThreatFox

---

## 🔒 Privacy & OPSEC

- **Menu bar lookups** open only the services you pick (or all of them with *Open all*) in your default browser; ⏎ analyzes in the app instead.
- **The IOC Analyzer queries APIs directly**: the analyzed value is sent to IPInfo, HackerTarget, Google DNS-over-HTTPS,
  rdap.org, Shodan InternetDB, abuse.ch (URLhaus / MalwareBazaar / ThreatFox), RIPEstat and, if configured,
  VirusTotal, AbuseIPDB and OTX. Bulk analysis sends every selected IOC.
  Do not analyze internal hostnames or other sensitive values.
- **Short URL resolution is off by default.** Following redirects means contacting the (possibly attacker-controlled)
  server from your IP. Enable it under **API Keys** only if your OPSEC allows it.

---

## 💻 Installation

### Option 1 — Download Prebuilt DMG
1. Download the latest `.dmg` from the [Releases](https://github.com/AchilleDellis99/SOC-Enrich-Tool-MacOS/releases) page, open it and drag **SOC** to **Applications**.
2. The app is not notarized by Apple (no paid Developer ID), so macOS blocks the first launch: open **System Settings → Privacy & Security** and click **Open Anyway**, or run `xattr -dr com.apple.quarantine /Applications/SOC.app`.
3. SOC appears in the **menu bar** (shield icon).

Releases are built by GitHub Actions from the tagged source (`.github/workflows/release.yml`), with a SHA-256 checksum next to each DMG.

### Option 2 — Build from Source
Requires Xcode 15 or later (macOS 13+ deployment target). Open `SOC.xcodeproj` and run the **SOC** scheme on **My Mac**.

```bash
git clone https://github.com/AchilleDellis99/SOC-Enrich-Tool-MacOS.git
cd SOC-Enrich-Tool-MacOS
open SOC.xcodeproj
```

### Running the tests

The IOC parsing, extraction and defang logic is covered by unit tests (`SOCTests` target).
Run them in Xcode with **⌘U** (scheme **SOC**), or from the terminal:

```bash
xcodebuild test -project SOC.xcodeproj -scheme SOC -destination 'platform=macOS'
```

CI (GitHub Actions) runs the tests and builds the app on every push.

---

## 📄 License

[MIT](LICENSE)
