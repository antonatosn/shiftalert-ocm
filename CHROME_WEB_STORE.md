# Chrome Web Store Publishing Kit — ShiftAlert for IBM On-Call Manager

Complete, copy-paste publishing handbook covering **every graphic asset and text field** across all four tabs of the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole).

---

## 0. Ready-to-Upload Graphic Assets (`store-assets/`)

All files below have been verified for exact Chrome Web Store dimensions and color format (24-bit opaque RGB PNG with **no alpha channel** for promo tiles and screenshots; 32-bit transparent RGBA PNG with 16 px safe padding for the `128×128` store icon):

| Chrome Web Store Slot                    | File                                                         | Dimensions   | Format                                           |
| ---------------------------------------- | ------------------------------------------------------------ | ------------ | ------------------------------------------------ |
| **Store icon** _(required)_              | `store-assets/store-icon-128x128.png`                        | `128 × 128`  | 32-bit RGBA PNG (96×96 mark + 16px safe padding) |
| **Screenshot 1** _(required)_            | `store-assets/screenshot-1-popup-triage-1280x800.png`        | `1280 × 800` | 24-bit RGB PNG (no alpha)                        |
| **Screenshot 2**                         | `store-assets/screenshot-2-sidepanel-workspace-1280x800.png` | `1280 × 800` | 24-bit RGB PNG (no alpha)                        |
| **Screenshot 3**                         | `store-assets/screenshot-3-alerts-and-dnd-1280x800.png`      | `1280 × 800` | 24-bit RGB PNG (no alpha)                        |
| **Screenshot 4**                         | `store-assets/screenshot-4-mix-match-filters-1280x800.png`   | `1280 × 800` | 24-bit RGB PNG (no alpha)                        |
| **Screenshot 5**                         | `store-assets/screenshot-5-proxy-and-privacy-1280x800.png`   | `1280 × 800` | 24-bit RGB PNG (no alpha)                        |
| **Small promo tile**                     | `store-assets/promo-small-440x280.png`                       | `440 × 280`  | 24-bit RGB PNG (no alpha)                        |
| **Marquee promo tile**                   | `store-assets/promo-marquee-1400x560.png`                    | `1400 × 560` | 24-bit RGB PNG (no alpha)                        |
| **Scalable SVG source** _(not uploaded)_ | `store-assets/shiftalert-logo.svg`                           | Vector       | SVG master logo                                  |

---

## 1. Package Tab

- **Upload file:** `shiftalert-v1.0.2.zip` (generated from the contents of `dist/` with `manifest.json` at the archive root).
- **Manifest Name:** `ShiftAlert for IBM On-Call Manager`
- **Short Name:** `ShiftAlert`
- **Version:** `1.0.2`

### Rebuild & Repackage Command

```bash
npm run verify
```

```powershell
# Creates a Chrome Web Store zip with forward-slash paths and manifest.json at root
pwsh -NoProfile -Command '
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$distRoot = (Resolve-Path "dist").Path
$zipPath = Join-Path (Get-Location).Path "shiftalert-v1.0.2.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
$zip = [System.IO.Compression.ZipFile]::Open($zipPath, [System.IO.Compression.ZipArchiveMode]::Create)
try {
  Get-ChildItem -Path $distRoot -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($distRoot.Length + 1).Replace("\", "/")
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $_.FullName, $rel, [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
  }
} finally { $zip.Dispose() }
'
```

### Automated Publishing via GitHub Actions (`.github/workflows/publish-cws.yml`)

Use [`.github/workflows/publish-cws.yml`](./.github/workflows/publish-cws.yml) to run the quality gate (`typecheck`, `lint`, `format:check`, `test:coverage`, `build`), zip `dist/` with `manifest.json` at root, and upload/submit via the **Chrome Web Store API v2** (`https://chromewebstore.googleapis.com`).

- **Required GitHub Secrets / Variables** (**Settings → Secrets and variables → Actions**):
  - `CWS_PUBLISHER_ID` — Chrome Web Store Publisher ID
  - `CWS_EXTENSION_ID` — 32-character Chrome Web Store Extension / Item ID
  - **One** auth option (`https://www.googleapis.com/auth/chromewebstore` scope):
    - **Service Account (WIF):** Variables `CWS_WIF_PROVIDER` + `CWS_SERVICE_ACCOUNT`
    - **Service Account JSON:** Secret `CWS_SERVICE_ACCOUNT_JSON`
    - **OAuth2 Refresh Token:** Secrets `CWS_CLIENT_ID`, `CWS_CLIENT_SECRET`, and `CWS_REFRESH_TOKEN`
- **How to trigger:**
  - **Manual:** **Actions → Publish to Chrome Web Store → Run workflow** (`publish: false` for draft upload only, or `publish: true` with `DEFAULT_PUBLISH` / `STAGED_PUBLISH`).
  - **Release tag:** Push a tag matching `manifest.json` (auto-uploads and submits for review):

    ```bash
    git tag v1.0.2 && git push origin v1.0.2
    ```

---

## 2. Store Listing Tab

### Product Details

- **Title (auto-populated from `manifest.json`, 34 / 75 chars):**
  ```text
  ShiftAlert for IBM On-Call Manager
  ```
- **Summary (auto-populated from `manifest.json`, 111 / 132 chars):**
  ```text
  Unofficial third-party Chrome MV3 incident alerting, proxy routing, and triage console for IBM On-Call Manager.
  ```
- **Category:** `Workflow & Planning` _(alternative: `Developer Tools`)_
- **Language:** `English`
- **Mature content:** `No`

### Detailed Description (copy-paste ready)

```text
ShiftAlert for IBM On-Call Manager is an independent, unofficial Chrome Manifest V3 extension that helps SREs and on-call engineers monitor, filter, and triage incidents from IBM On-Call Manager directly in Chrome.

KEY FEATURES

• Reliable MV3 Polling & Watchdog
  - Durable chrome.alarms background polling (30s default; optional 5s / 10s / 15s fast-poll mode).
  - Conditional ETag / If-Modified-Since (304 Not Modified) caching and automatic exponential backoff on HTTP 429 / 5xx.
  - Explicit toolbar badge (!) and desktop alerts if authentication fails or polling goes offline so monitoring never fails silently.

• Zero-Miss Escalation, 7 Synthesized Sirens & Configurable Acknowledge
  - Per-priority (P1–P5) alert matrix supporting persistent desktop notifications, 7 distinct synthesized Web Audio sirens (plus chimes/pings with per-sound Play/Stop previews via an isolated MV3 offscreen document), re-nagging intervals, and optional pop-to-front Critical Alert Windows.
  - Configurable Acknowledge Button Behavior: silent local triage by default, or opt-in IBM On-Call Manager updates (POST /api/incimgmt/v1/{id}) for state, group, and Current User or specific owner assignment.
  - Built-in Desktop Delivery Test and OS Do Not Disturb / Focus Assist guides for Windows, macOS, and ChromeOS.

• Keyboard-First Popup & Native Side Panel Workspace
  - Compact 380×520 toolbar popup with fuzzy search (/), keyboard triage (J/K, A to acknowledge, Enter to open), Off-Shift muting, and adaptive Dark/Light themes.
  - Persistent Chrome Side Panel workspace showing correlated events, incident timelines, direct runbook links, local timestamped debugging notes, and one-click Markdown report copy.

• Two-Stage Mix-and-Match Alert Filters, Directory Sync & Bulk Alias Import
  - Stage 1 server-side IBM Cloud Event Management Swagger 2.0 filter syntax linter (incident_filter and event_filter_1..5).
  - Stage 2 nested client-side ALL/ANY rule builder matching priority, service, owner, team aliases, summary, and event fields—complete with IBM Groups & Users API sync, Bulk Group Alias Import (uuid = label with # comments), and a live match preview.

• Corporate Proxy Routing & Dynamic Host Permissions
  - Zero static host permissions bundled; Chrome host access is requested dynamically strictly for the user-configured API origin.
  - Supports System Default, Scoped PAC (HTTP/HTTPS/SOCKS4/SOCKS5 with optional HTTP 407 proxy auth scoped strictly to your OCM hostname while routing all other traffic DIRECT), PAC URL, and custom Reverse Proxy base URLs.

• Local-Only Privacy & Credential-Free Config Backup
  - All credentials, alert rules, Current User setting, and incident/directory snapshots stay strictly on your device in chrome.storage.local (or optional chrome.storage.session cleared when Chrome closes).
  - Zero analytics, zero external telemetry, zero remote code, automatic secret redaction in diagnostics exports, and credential-free JSON configuration import/export (stripping API keys, passwords, proxy usernames, and custom proxy headers).

REQUIREMENTS
Requires an existing IBM On-Call Manager account and API key (API Key Name + Password): Incident Query scope for monitoring, plus optional public.groups / public.users scopes for group & user pickers and optional cem.incidents.edit_incidents scope if opting into IBM incident updates on acknowledge.

DISCLAIMER
ShiftAlert is an independent, unofficial third-party extension and is not affiliated with, endorsed by, or sponsored by International Business Machines Corporation (IBM). IBM and IBM On-Call Manager are trademarks of International Business Machines Corporation.
```

### Additional Fields (Store Listing)

- **Official URL:** _(optional — link to your verified GitHub Pages site or leave blank)_
- **Homepage URL:** `https://github.com/antonatosn/shiftalert-ocm`
- **Support URL:** `https://github.com/antonatosn/shiftalert-ocm/issues`
- **Google Analytics ID:** _(leave blank — zero analytics)_

### Screenshot Captions (for accessibility / reference)

1. `Keyboard-first toolbar popup in Dark and Light modes with fuzzy search, J/K/A triage shortcuts, and live watchdog status.`
2. `Persistent Chrome Side Panel incident workspace with correlated events, timeline history, runbook links, and local Markdown notes.`
3. `OS Do Not Disturb delivery readiness checker (Windows, macOS, ChromeOS), P1–P5 escalation matrix, and Critical Alert pop-up window.`
4. `Two-stage mix-and-match alert rule builder with nested ALL/ANY groups, live queue match preview, Swagger syntax linter, and team UUID aliases.`
5. `Host-scoped corporate PAC proxy manager with optional HTTP 407 authentication and local-only credential storage.`

---

## 3. Privacy Practices Tab

### Single Purpose Description

```text
Monitor and alert on-call engineers to active incidents from their configured IBM On-Call Manager account, with optional host-scoped proxy routing for corporate networks and local incident triage views inside Chrome.
```

### Permission Justifications

Copy each row verbatim into the Chrome Web Store Privacy tab:

| Permission                                                                              | Justification                                                                                                                                                                                                                                                                                                        |
| --------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `alarms`                                                                                | Drives reliable background incident polling on a minimum 30-second interval (`chrome.alarms`) and schedules re-nagging reminders and exponential failure backoff across Manifest V3 service worker hibernation cycles.                                                                                               |
| `notifications`                                                                         | Displays persistent desktop alerts for new or escalated incidents, alerts when monitoring goes offline or authentication fails, and runs the user-initiated OS Do Not Disturb delivery verification test.                                                                                                            |
| `storage`                                                                               | Persists user configuration, mix-and-match alert filter rules, team aliases, optional Current User setting, cached incident/group/user snapshots, bounded poll telemetry logs, and user-entered API credentials locally in `chrome.storage.local` (or optionally `chrome.storage.session`). Never synced externally. |
| `offscreen`                                                                             | Hosts an isolated Manifest V3 offscreen document (`src/offscreen/offscreen.html`) required to play synthesized Web Audio alert sirens (`AUDIO_PLAYBACK`) and run an optional sub-30s fast-poll timer (`WORKERS`) when explicitly enabled by the user.                                                                |
| `idle`                                                                                  | Detects when the computer wakes from sleep or unlocks (`chrome.idle.onStateChanged`) to reconcile polling schedules and immediately check for incidents missed while away.                                                                                                                                           |
| `sidePanel`                                                                             | Renders the persistent incident triage workspace (`src/ui/sidepanel/sidepanel.html`) inside Chrome's native Side Panel so engineers can inspect correlated events, timelines, runbooks, and local notes alongside their browser tabs.                                                                                |
| `proxy`                                                                                 | Allows users on corporate networks to configure a strictly host-scoped PAC script (`pac_script`) that routes only their configured IBM On-Call Manager hostname(s) through their HTTP/HTTPS/SOCKS proxy while sending all other browser traffic `DIRECT`.                                                            |
| `webRequest`                                                                            | Used together with `webRequestAuthProvider` solely to listen for proxy authentication challenges (`onAuthRequired`) and completion/error events, with listeners dynamically registered **only** for origins explicitly granted by the user.                                                                          |
| `webRequestAuthProvider`                                                                | Supplies user-configured proxy credentials to Chrome **only** for origins explicitly granted by the user when a configured corporate proxy responds with HTTP 407 Proxy Authentication Required.                                                                                                                     |
| `tabs` _(optional)_                                                                     | Requested only when needed to open incident deep links in IBM On-Call Manager or open `chrome://settings/content/notifications` from the OS notification readiness guide.                                                                                                                                            |
| `optional_host_permissions` (`https://*/*`, `http://localhost/*`, `http://127.0.0.1/*`) | Zero static host permissions are declared; all API and proxy host access is requested dynamically at runtime strictly for the exact origin configured by the user (their IBM On-Call Manager API base URL, corporate reverse-proxy relay, or local testing server).                                                  |

### Remote Code Declaration

- **Are you using remote code?** Select **`No, I am not using Remote code`**
- **Explanation (if prompted):**
  ```text
  All JavaScript, CSS, HTML, and Web Audio synthesis code is bundled statically inside the extension package at build time under a strict CSP (script-src 'self'; object-src 'self'). No external scripts, stylesheets, fonts, or remotely hosted code are ever loaded or executed.
  ```

### Data Usage Checkboxes

- **Check:**
  - `[x]` **Authentication information** — User-entered IBM On-Call Manager API key (and optional corporate proxy password), stored strictly locally in `chrome.storage.local` or `chrome.storage.session` and transmitted solely to the user's configured OCM/proxy endpoint.
  - `[x]` **Website content** — Incident payloads, correlated events, timelines, and optional group/user summaries fetched from the user's configured IBM On-Call Manager API endpoint and cached locally on-device for diffing, filtering, and triage (plus optional incident state, group, or owner updates sent on acknowledge only when explicitly enabled by the user).
- **Leave UNCHECKED:** Personally identifiable information, Health information, Financial and payment information, Personal communications, Location, Web history, User activity.
- **Limited Use Certifications (check all 3):**
  - `[x]` I do not sell or transfer user data to third parties, outside of the approved use cases.
  - `[x]` I do not use or transfer user data for purposes that are unrelated to my item's single purpose.
  - `[x]` I do not use or transfer user data to determine creditworthiness or for lending purposes.

### Privacy Policy URL

Host [PRIVACY.md](./PRIVACY.md) at a public HTTPS URL—for example:

- Public GitHub repository file _(ready immediately after pushing)_: `https://github.com/antonatosn/shiftalert-ocm/blob/main/PRIVACY.md`
- GitHub Pages _(optional)_: `https://antonatosn.github.io/shiftalert-ocm/PRIVACY`

### Testing Instructions for Chrome Web Store Reviewers

Paste this into the **"Testing instructions" / "Notes for reviewer"** field during submission so reviewers can verify all core features even without an IBM On-Call Manager account:

```text
ShiftAlert connects to a user's own IBM On-Call Manager API endpoint configured by the user (zero static host permissions or default IBM hostnames are bundled). Reviewers without an IBM On-Call Manager account can verify the complete UI, alerting pipeline, audio library, filtering engine, proxy generator, desktop readiness checks, and credential-free config backup offline using the built-in simulation tools:

1. Connection & Shift tab (open Options Studio via ShiftAlert toolbar icon -> gear icon, or right-click icon -> Options):
   - Enter any sample API Base URL (e.g. https://ocm.example.com/api) and observe the paired Incident Web UI URL Template auto-update to https://ocm.example.com/incidents/{id} (Linked to API Base URL; editing the template unlinks them without altering API Base URL).
   - Observe the dynamic Grant Host Access indicator requesting access solely for the entered origin, plus the optional Current User field.
2. Alerts & Audio tab:
   - Click "Test Desktop Delivery" to verify Chrome desktop notifications and the OS Do Not Disturb readiness guide (Windows / macOS / ChromeOS).
   - In the Siren & Sound Library, click individual Play / Stop buttons across all 7 synthesized Web Audio sirens (Classic Two-Tone Siren, Submarine Klaxon, Hi-Lo European Siren, Rising Sweep Wail, Classic On-Call Pager, Red-Alert Radar Pulse, Emergency Airhorn) plus chimes/pings, or use per-priority Play/Stop buttons in P1–P5.
   - Inspect Acknowledge Button Behavior ("Local only" default vs. opt-in "Update incident in IBM On-Call Manager" with live JSON payload preview for state, group, and Current User assignment).
   - Click "Simulate P1 Alert" to inject a local synthetic P1 incident. This triggers the red toolbar badge, persistent notification, Web Audio siren, and opens the Critical Alert Window (where you can test Acknowledge and Silence Siren).
3. Popup & Side Panel:
   - Click the ShiftAlert toolbar icon to inspect the simulated incident in the 380x520 Popup, test fuzzy search (/), keyboard triage (J/K/A), and Dark/Light theme switching.
   - Click the Side Panel button in the popup header to open the persistent Incident Workspace and add a local timestamped note or copy a Markdown report.
4. Alert Filters tab:
   - Click "+ Add Rule" to create a mix-and-match rule and observe the real-time "Live Match Preview" evaluate the built-in sample queue, plus test the Stage 1 Swagger filter syntax linter.
   - Under Team UUID Aliases, click "Bulk Import" and paste sample "uuid = Team Label" lines with "#" comment lines to verify comment-aware preview and import.
5. Proxy Manager tab:
   - First ensure a sample API Base URL (e.g. https://ocm.example.com/api) is entered in Connection & Shift (and observe the linked Incident Web UI URL Template), then switch to Proxy Manager -> Scoped PAC, enter any sample proxy host/port (e.g. proxy.example.com:8080), and observe the generated host-scoped PAC script preview routing only ocm.example.com via the proxy while returning DIRECT for all other browsing.
6. Privacy & Backup verification:
   - Under Privacy & Diagnostics -> Import / Export Configuration, click Export to inspect the pre-download notice confirming API keys, passwords, proxy usernames, and custom proxy headers are stripped from exported JSON backups.
   - No remote code or external telemetry exists; all credentials and cached state remain strictly in chrome.storage.local (or chrome.storage.session when Session-Only Secrets is enabled).
```

---

## 4. Distribution Tab

- **Visibility:**
  - Choose **Public** to list openly on the Chrome Web Store for all IBM On-Call Manager users.
  - Or choose **Unlisted** if you prefer link-only distribution.
- **Pricing:** `Free`
- **Geographic Distribution:** `All regions`
- **Version 1.0.2 Release Notes (optional):**

```text
ShiftAlert for IBM On-Call Manager (v1.0.2):
- Manifest V3 durable polling (30s default, optional 5s fast poll) with ETag / 304 caching and health watchdog
- Zero static host permissions: dynamic Grant Host Access for user-configured API origins plus linked Web UI URL templates
- 7 distinct synthesized Web Audio sirens + chimes with per-sound Play/Stop previews, Critical Alert pop-up windows, and OS DND readiness checker
- Configurable Acknowledge Behavior (Local only default, or opt-in IBM incident state/group/Current User updates)
- Keyboard-first 380x520 triage popup (Dark & Light) and persistent Chrome Side Panel workspace
- Two-stage mix-and-match alert filter builder, IBM Groups/Users API directory sync, and Bulk Group Alias Import with comments
- Corporate proxy support (System Default, Scoped PAC with 407 auth, PAC URL, Reverse Proxy)
- 100% local-only storage, credential-free JSON config import/export, and zero external telemetry
- Security hardening (v1.0.2): HTTPS-only API & PAC URL validation (loopback HTTP allowed for local dev), origin/proxy-bound credentials, redirect blocking, 5 MiB bounded responses, credential-safe default config import with network diff confirmation, prototype-safe alias/incident lookups with ErrorBoundary recovery, ReDoS regex guards, Markdown report escaping, and fail-open PAC routing (mandatory: false)
```

---

## 5. Pre-Submission Checklist

- [ ] Pay the one-time $5 Chrome Web Store developer registration fee (if new developer account).
- [ ] Push `PRIVACY.md` to a public HTTPS URL and verify it loads without login.
- [ ] Upload `shiftalert-v1.0.2.zip` under **Package**.
- [ ] Upload `store-assets/store-icon-128x128.png`, `store-assets/screenshot-1..5`, `store-assets/promo-small-440x280.png`, and `store-assets/promo-marquee-1400x560.png` under **Store listing**.
- [ ] Paste the Description, Single Purpose, Permission Justifications, Data Disclosures, Privacy Policy URL, and Reviewer Testing Instructions.
- [ ] Submit for review.
