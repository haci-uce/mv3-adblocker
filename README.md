# Lightweight Ad Blocker (Manifest V3)

A zero-telemetry, lightweight Chrome/Chromium ad and tracker blocker built on **Manifest V3** using the native `declarativeNetRequest` API and minimal CSS cosmetic filtering.

## Features

- **Zero Telemetry & Low Overhead:** Uses Chromium's native `declarativeNetRequest` engine instead of heavy background request interception.
- **Modular Rule Sets:** Includes separate toggleable rulesets for `ads`, `privacy`, and `turkish` filters (`rules/`).
- **Cosmetic Filtering & Popup UI:** Clean popup interface (`popup.html`, `popup.js`, `popup.css`) paired with lightweight cosmetic CSS hiding (`content.js`).

## Installation (Unpacked)

1. Open `chrome://extensions/` in Chrome, Brave, or Chromium.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select this repository folder.
