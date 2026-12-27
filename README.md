# Lightweight Ad Blocker (Manifest V3)

A zero-telemetry, lightweight Chrome/Chromium ad and tracker blocker built on **Manifest V3** using the native `declarativeNetRequest` (DNR) API and minimal CSS cosmetic filtering.

## Features

- **Native Manifest V3 Engine:** Uses static DNR rulesets (`rules/`) instead of heavy background request interception.
- **Modular Filter Categories:** Independently toggleable rulesets compiled from **EasyList** (`ads`), **EasyPrivacy** (`privacy`), and **AdGuard Turkish** (`turkish`).
- **Per-Site Whitelisting:** Pause or resume protection for the active site directly from the popup via dynamic DNR allow rules.
- **Lightweight Cosmetic Filtering:** Hides common ad containers without blocking cookie consent banners.

## Installation (Unpacked)

1. Clone this repository (or download and extract the ZIP):
   ```bash
   git clone https://github.com/haci-uce/mv3-adblocker.git
   ```
2. Open `chrome://extensions/` in Chrome, Brave, or Chromium.
3. Enable **Developer mode** in the top-right corner.
4. Click **Load unpacked** and select the cloned `mv3-adblocker` folder.

## Updating Filter Lists

To re-download the latest upstream filter lists and recompile the static DNR rulesets under `rules/`:

```bash
uv run scripts/update_rules.py
```
