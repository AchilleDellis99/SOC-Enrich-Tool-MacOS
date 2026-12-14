## Install

1. Download **SOC-Enrich-Tool-vX.Y.Z.dmg** below, open it and drag **SOC** to **Applications**.
2. Open SOC from Applications. The app is open source and **not notarized by Apple** (no paid Developer ID), so the first time macOS blocks it:
   - Open **System Settings → Privacy & Security**, scroll down and click **Open Anyway** next to "SOC", then confirm.
   - Or, from Terminal: `xattr -dr com.apple.quarantine /Applications/SOC.app`
3. SOC lives in the **menu bar** (shield icon): it has no Dock icon until you open the IOC Analyzer.

Verify the download with the `.sha256` file: `shasum -a 256 -c SOC-Enrich-Tool-vX.Y.Z.dmg.sha256`

## Highlights

- **Email analyzer**: drop a `.eml` for SPF/DKIM/DMARC, the Received path, phishing signals, attachment hashes, then analyze every IOC in one click.
- **Bulk IOC extraction** from emails, reports and logs, with defanged Markdown/CSV reports.
- **Quick verdict** in the menu bar, plus a global shortcut and the Services menu to analyze from any app.
- Free intelligence without API keys: domain age (RDAP), Shodan InternetDB, ThreatFox, URLhaus, MalwareBazaar.
- Honest verdicts: errors and missing data are never shown as "Clean".

See the [README](https://github.com/AchilleDellis99/SOC-Enrich-Tool-MacOS#readme) for details.
