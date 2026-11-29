<p align="center">
  <img src="./store-assets/store-icon-128x128.png" alt="ShiftAlert Logo" width="88" height="88" />
</p>

<h1 align="center">ShiftAlert for IBM On-Call Manager</h1>

<p align="center">
  <a href="https://github.com/antonatosn/shiftalert-ocm/actions/workflows/ci.yml"><img src="https://github.com/antonatosn/shiftalert-ocm/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/antonatosn/shiftalert-ocm/actions/workflows/codeql.yml"><img src="https://github.com/antonatosn/shiftalert-ocm/actions/workflows/codeql.yml/badge.svg" alt="CodeQL" /></a>
  <a href="https://github.com/antonatosn/shiftalert-ocm/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/coverage-94%25-22C55E?logo=vitest&logoColor=white" alt="Test Coverage 94%" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/antonatosn/shiftalert-ocm?color=22C55E" alt="License: MIT" /></a>
  <a href="./SECURITY.md"><img src="https://img.shields.io/badge/security-policy-2563EB?logo=github&logoColor=white" alt="Security Policy" /></a>
</p>

<p align="center">
  <a href="https://github.com/antonatosn/shiftalert-ocm"><img src="https://img.shields.io/github/languages/top/antonatosn/shiftalert-ocm?color=3178C6&logo=typescript&logoColor=white" alt="Top Language: TypeScript" /></a>
  <img src="https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white" alt="Chrome Manifest V3" />
  <img src="https://img.shields.io/badge/React-19-149ECA?logo=react&logoColor=white" alt="React 19" />
  <img src="https://img.shields.io/badge/Tailwind%20CSS-4-06B6D4?logo=tailwindcss&logoColor=white" alt="Tailwind CSS 4" />
  <img src="https://img.shields.io/badge/Zod-4-3E67B1?logo=zod&logoColor=white" alt="Zod 4" />
  <a href="https://github.com/antonatosn/shiftalert-ocm/issues"><img src="https://img.shields.io/github/issues/antonatosn/shiftalert-ocm" alt="GitHub Issues" /></a>
</p>

An independent, unofficial **Chrome Manifest V3** extension for monitoring, filtering, and triaging on-call incidents from **IBM On-Call Manager** directly in Chrome.

> **Disclaimer:** ShiftAlert is an independent, unofficial third-party extension. It is **not** affiliated with, endorsed by, or sponsored by International Business Machines Corporation (IBM). IBM and IBM On-Call Manager are trademarks of International Business Machines Corporation.

<p align="center">
  <img src="./store-assets/promo-marquee-1400x560.png" alt="ShiftAlert for IBM On-Call Manager Preview" width="100%" />
</p>

---

## Features

- **Reliable MV3 Polling & Health Watchdog**
  - Durable background polling driven by `chrome.alarms` (**30s default** to stay friendly to API rate limits, with optional **5s / 10s / 15s Fast Poll** mode using an isolated offscreen timer + 30s alarm watchdog).
  - Conditional `ETag` / `If-Modified-Since` (`304 Not Modified`) caching and automatic exponential backoff on HTTP `429` / `5xx`.
  - Rolling lookback window (`starttime`) with client-side state diffing to catch new pages, reassignments, priority escalations, and reopens.
  - Explicit toolbar badge (`!`) and desktop alerts when authentication fails (`400`/`401`/`403`) or monitoring goes offline—no silent disconnects.
- **Priority-Based Alerting & Audio Sirens**
  - Configurable per-priority (P1–P5) matrix for persistent desktop notifications, Web Audio sirens via an isolated MV3 offscreen document, re-nagging intervals, and optional pop-to-front Critical Alert Windows.
  - Built-in **Desktop Delivery & Do Not Disturb (DND) Readiness Check** with OS-specific setup guides for **Windows**, **macOS**, and **ChromeOS**.
- **Keyboard-First Popup & Persistent Side Panel**
  - Compact `380×520` toolbar popup with fuzzy search, `J`/`K` navigation, `A` acknowledge, `Enter` open incident, and adaptive Light/Dark themes.
  - Persistent Chrome Side Panel workspace with correlated event inspection, incident timeline history, runbook links, local timestamped notes, and Markdown report export.
- **Two-Stage Mix-and-Match Alert Filters**
  - Stage 1 server-side filter syntax linter (`incident_filter` and `event_filter_1..5`) for the IBM Cloud Event Management Swagger 2.0 API.
  - Stage 2 client-side nested `ALL`/`ANY` rule builder matching priority, service, owner, team (with friendly UUID alias mapping), summary, and event fields—plus a live match preview.
- **Corporate Proxy Support**
  - **System Default** browser proxy
  - **Scoped PAC** (HTTP, HTTPS, SOCKS4, SOCKS5) with optional HTTP `407` proxy authentication—strictly scoped to your configured OCM hostname(s) while routing all other browsing `DIRECT`
  - **PAC URL**
  - **Reverse Proxy** (custom API base URL and custom request headers)
- **Local-Only Privacy & Security**
  - Credentials and incident payloads stay strictly on-device in `chrome.storage.local` (or optional `chrome.storage.session` cleared on browser exit). Never uses `chrome.storage.sync`, external analytics, or remote code.
  - Diagnostics export automatically redacts passwords, Basic/Bearer tokens, and reverse-proxy header values. See [PRIVACY.md](./PRIVACY.md).

---

## Installation

### Load Locally from Source (Developer Mode)

1. Install dependencies and build the production bundle:

   ```bash
   npm install
   npm run build
   ```

2. Open `chrome://extensions` in Chrome.
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select the `dist/` folder.

### Chrome Web Store Packaging

See [CHROME_WEB_STORE.md](./CHROME_WEB_STORE.md) for the store listing copy, permission justifications, privacy disclosures, and upload zip instructions.

---

## Configuration Quickstart

1. Click the **ShiftAlert** toolbar icon and open **Options Studio** (or right-click the icon → **Options**).
2. Under **Connection & Shift**:
   - Confirm your **API Base URL** (defaults to `https://oncallmanager.ibm.com/api`).
   - Enter your IBM On-Call Manager **API Key Name** and **API Key Password** (read-only Incident Query permissions).
   - Keep the **30s** default poll interval (or optionally switch to `5s (Fast Poll)` if your rate limits allow).
   - Click **Test Connection & Sync Attributes** and **Save Changes**.
3. Under **Alerts & Audio**:
   - Run **Test Desktop Delivery** to verify OS notifications aren't silenced by Focus Assist / Do Not Disturb.
4. Under **Alert Filters** and **Proxy Manager** (optional):
   - Add team UUID aliases, mix-and-match alert rules, or corporate proxy routing.

---

## Development & Verification

Built with **TypeScript (strict mode)**, **React 19**, **Tailwind CSS v4**, **Zod**, **Vite**, **Vitest**, and **Playwright**.

| Command                 | Description                                                                       |
| ----------------------- | --------------------------------------------------------------------------------- |
| `npm run dev`           | Watch-mode Vite build into `dist/`                                                |
| `npm run build`         | Production Chrome MV3 bundle into `dist/`                                         |
| `npm run typecheck`     | Strict TypeScript check (`tsc --noEmit`)                                          |
| `npm run lint`          | ESLint with `typescript-eslint`, React Hooks, and `jsx-a11y`                      |
| `npm run format`        | Format all files with Prettier                                                    |
| `npm run format:check`  | Verify Prettier formatting                                                        |
| `npm run test`          | Run unit & UI component tests (Vitest + RTL + `vitest-axe`)                       |
| `npm run test:coverage` | Run Vitest with coverage thresholds                                               |
| `npm run test:e2e`      | Run Chromium MV3 extension E2E suite via Playwright                               |
| `npm run verify`        | Run `typecheck`, `lint`, `format:check`, `test:coverage`, `build`, and `test:e2e` |

---

## License, Privacy & Trademark Notice

- **License:** [MIT](./LICENSE)
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Privacy Policy:** [PRIVACY.md](./PRIVACY.md)
- **Store Submission Docs:** [CHROME_WEB_STORE.md](./CHROME_WEB_STORE.md)
- **Issues & Support:** [github.com/antonatosn/shiftalert-ocm/issues](https://github.com/antonatosn/shiftalert-ocm/issues)
- **Trademarks:** ShiftAlert is an independent, unofficial third-party project and is not affiliated with, endorsed by, or sponsored by IBM. IBM and IBM On-Call Manager are trademarks of International Business Machines Corporation.
