# Chrome Web Store Submission Kit — ShiftAlert for IBM On-Call Manager

Use the copy below when submitting the built `dist/` package to the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole).

---

## 1. Store Listing Details

- **Extension Name:** `ShiftAlert for IBM On-Call Manager`
- **Short Name (`manifest.json`):** `ShiftAlert`
- **Category:** `Workflow & Planning` (or `Developer Tools`)
- **Language:** `English`
- **Summary (<= 132 chars):**
  `Unofficial third-party Chrome MV3 incident alerting, proxy routing, and triage console for IBM On-Call Manager.`

### Detailed Description

```text
ShiftAlert for IBM On-Call Manager is an independent, unofficial Chrome Manifest V3 extension that helps SREs and on-call engineers monitor, filter, and triage incidents from IBM On-Call Manager directly in Chrome.

Key Features:
• Reliable MV3 Polling & Watchdog: Durable chrome.alarms polling (30s default; optional 5s fast-poll mode), conditional ETag / 304 caching, exponential backoff on HTTP 429/5xx, and explicit disconnect/auth-failure alerts so monitoring never fails silently.
• Priority-Based Alerting & Audio Sirens: Configurable notifications, looping Web Audio sirens via an isolated MV3 offscreen document, re-nagging reminders, and optional pop-to-front critical alert windows for P1/P2 pages.
• Desktop Delivery & DND Readiness Check: Built-in closed-loop desktop notification verification and setup guides for Windows, macOS, and ChromeOS.
• Compact Popup & Persistent Side Panel: Keyboard-first fuzzy search, local acknowledge/snooze/notes, correlated event inspection, timeline history, runbook links, and one-click deep links to IBM On-Call Manager.
• Mix-and-Match Alert Filters: Two-stage filtering combining validated server-side query filters with nested client-side ALL/ANY rules by priority, service, owner, team alias, and summary.
• Corporate Proxy Support: Works with System Default proxy, Scoped PAC routing (HTTP/HTTPS/SOCKS4/SOCKS5 with optional 407 proxy auth scoped strictly to your OCM host), PAC URLs, or custom Reverse Proxy endpoints.
• Local-Only Privacy: Credentials and incident data stay strictly on your device (chrome.storage.local or optional chrome.storage.session) with zero external telemetry or third-party servers.

Note: Requires your own IBM On-Call Manager account and read-only Incident Query API key.

Disclaimer: ShiftAlert is an independent, unofficial third-party extension and is not affiliated with, endorsed by, or sponsored by International Business Machines Corporation (IBM). IBM and IBM On-Call Manager are trademarks of International Business Machines Corporation.
```

---

## 2. Single Purpose Description (Privacy Tab)

```text
Monitor and alert on-call engineers to active incidents from their configured IBM On-Call Manager account, with optional scoped proxy routing for corporate networks and local incident triage views in Chrome.
```

---

## 3. Permission Justifications (Privacy Tab)

Copy each justification into the corresponding field in the Chrome Web Store Developer Dashboard:

| Permission                                                                              | Justification                                                                                                                                                                                                                                          |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `alarms`                                                                                | Drives reliable background incident polling on a minimum 30-second interval (`chrome.alarms`) and schedules re-nagging reminders and failure backoff across Manifest V3 service worker hibernation cycles.                                             |
| `notifications`                                                                         | Displays persistent desktop alerts for new or escalated incidents, alerts when monitoring goes offline or authentication fails, and runs the user-initiated OS Do Not Disturb delivery test.                                                           |
| `storage`                                                                               | Stores user configuration, alert filter rules, team aliases, cached incident snapshots, bounded poll logs, and user-entered API credentials locally in `chrome.storage.local` (or optionally `chrome.storage.session`). Never synced externally.       |
| `offscreen`                                                                             | Hosts an isolated Manifest V3 offscreen document (`src/offscreen/offscreen.html`) required to play synthesized Web Audio alert sirens (`AUDIO_PLAYBACK`) and run an optional sub-30s fast-poll timer (`WORKERS`) when explicitly selected by the user. |
| `idle`                                                                                  | Detects when the computer wakes from sleep or unlocks (`chrome.idle.onStateChanged`) to reconcile polling schedules and immediately check for incidents missed while away.                                                                             |
| `sidePanel`                                                                             | Renders the persistent incident triage workspace (`src/ui/sidepanel/sidepanel.html`) inside Chrome's native Side Panel so engineers can inspect correlated events, timelines, runbooks, and local notes alongside their browser tabs.                  |
| `proxy`                                                                                 | Allows users on corporate networks to configure a strictly scoped PAC script (`pac_script`) that routes only their configured IBM On-Call Manager hostname(s) through their HTTP/HTTPS/SOCKS proxy while sending all other browser traffic `DIRECT`.   |
| `webRequest`                                                                            | Used together with `webRequestAuthProvider` solely to listen for proxy authentication challenges (`onAuthRequired`) when the user enables authenticated Scoped Proxy or PAC routing.                                                                   |
| `webRequestAuthProvider`                                                                | Supplies user-configured proxy credentials to Chrome when a configured corporate proxy responds with HTTP 407 Proxy Authentication Required for IBM On-Call Manager traffic.                                                                           |
| `tabs` _(optional)_                                                                     | Requested only when needed to open incident deep links in IBM On-Call Manager or open `chrome://settings/content/notifications` from the notification health guide.                                                                                    |
| `host_permissions` (`https://oncallmanager.ibm.com/*`)                                  | Required to execute read-only REST GET requests against the IBM On-Call Manager Incident Query API (`/api/incidentquery/v2`, `/api/incidentquery/v1`, `/events`, `/timeline`, `/attributes`).                                                          |
| `optional_host_permissions` (`https://*/*`, `http://localhost/*`, `http://127.0.0.1/*`) | Requested dynamically at runtime only when a user explicitly configures a custom API base URL, corporate reverse-proxy relay endpoint, or local testing server.                                                                                        |

---

## 4. Data Usage & Privacy Disclosures (Privacy Tab)

- **Privacy Policy URL:** Host `PRIVACY.md` publicly (for example, on GitHub Pages or a public GitHub repo) and paste its public HTTPS URL into the **Privacy policy** field.
- **Are you using remote code?** **No** — all JavaScript/CSS/HTML is bundled locally inside the extension package (`script-src 'self'; object-src 'self'`).
- **What user data do you plan to collect?**
  - **Authentication information** — only because the extension stores the user's API key (and optional proxy password) locally to authenticate directly against the user's configured OCM server.
  - **Website content** _(optional/conservative disclosure if asked about API responses)_ — read-only incident payloads retrieved from the user's configured OCM endpoint and cached locally on-device.
  - All other categories (Personally identifiable info beyond incident owner names from OCM, health, financial, location, web history, user activity): **Unchecked**.
- **Certifications (check all three):**
  - Data is not sold to third parties.
  - Data is not used or transferred for purposes unrelated to the item's core functionality.
  - Data is not used or transferred to determine creditworthiness or for lending purposes.

---

## 5. Packaging for Upload

1. Run the full verification suite and production build:

   ```bash
   npm run verify
   ```

2. Zip the **contents** of `dist/` (making sure `manifest.json` is at the root of the `.zip`, not inside a nested `dist/` folder):

   ```powershell
   Compress-Archive -Path .\dist\* -DestinationPath .\shiftalert-v1.0.0.zip -Force
   ```

3. Upload `shiftalert-v1.0.0.zip` in the Chrome Web Store Developer Dashboard.
