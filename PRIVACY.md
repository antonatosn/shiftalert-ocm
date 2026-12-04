# Privacy Policy — ShiftAlert for IBM On-Call Manager

**Effective Date:** December 4, 2026

ShiftAlert for IBM On-Call Manager ("ShiftAlert") is an independent, unofficial third-party Chrome extension built for monitoring and triaging incidents from a user's own IBM On-Call Manager account.

> **Disclaimer:** ShiftAlert is not affiliated with, endorsed by, or sponsored by International Business Machines Corporation (IBM). IBM and IBM On-Call Manager are trademarks of International Business Machines Corporation.

## 1. Summary

- **No developer backend or third-party analytics:** ShiftAlert does not collect, sell, rent, or transmit your personal data, credentials, or incident data to the extension author or any third-party analytics/tracking service.
- **Direct communication & dynamic host permissions only:** ShiftAlert declares zero static `host_permissions` in `manifest.json` and does not request `proxy`, `webRequest`, or `webRequestAuthProvider` permissions. Host access is requested dynamically via `optional_host_permissions` solely for the exact API origin you configure, and all network requests go directly from your browser (using Chrome's built-in system/corporate network settings) to your configured IBM On-Call Manager API endpoint.
- **Local-only storage:** All settings, credentials, and cached incident/directory data remain strictly on your device in Chrome extension storage (`chrome.storage.local` or `chrome.storage.session`). ShiftAlert never uses `chrome.storage.sync`.

## 2. Data Handled by the Extension

ShiftAlert processes only the minimum data required to deliver on-call incident alerts and optional triage actions:

1. **Authentication Credentials & User Identity (Optional / User-Provided):**
   - IBM On-Call Manager API Key Name and API Key Password (sent via HTTP Basic Auth solely to your configured API base URL and bound to its origin).
   - Optional **Current User (`currentUserId`)** configured locally for optional owner assignment on acknowledge.
   - Stored exclusively in `chrome.storage.local`, or optionally in `chrome.storage.session` (cleared automatically when the browser closes) when **Session-Only Secrets** is enabled in Options.
2. **Incident, Event, Group & User Payloads:**
   - ShiftAlert fetches incident summaries, priorities, states, owners, teams, correlated events, timelines, groups (`GET /api/groups/v1`), and user summaries (`GET /api/users/v1`) from your configured IBM On-Call Manager API endpoint.
   - Optionally, **only** when you explicitly opt into **Update incident in IBM On-Call Manager** under **Options → Alerts & Audio → Acknowledge Button Behavior**, acknowledging an incident sends your configured state, group, or owner update (`POST /api/incimgmt/v1/{id}`) to your configured API endpoint. In the default **Local only** mode, acknowledging silences the local alarm without modifying server state.
   - Incident snapshots, cached groups, and cached user summaries are stored strictly locally in `chrome.storage.local` to detect state transitions, avoid duplicate alerts, power group/owner pickers, support local search/filtering, and provide offline resilience.
3. **Extension Configuration, Exports & Diagnostics:**
   - Alert rules, notification preferences, team aliases, shift status, optional `currentUserId`, and a bounded local ring buffer of recent poll status logs (max 100 entries).
   - Diagnostics export automatically redacts credentials, Basic/Bearer tokens, and stored secrets inside the background service worker before previewing or downloading locally.
   - Configuration JSON backup exports automatically strip `apiKeyName`, `currentUserId`, and passwords, accompanied by a pre-download notice before saving.

## 3. Data Sharing and Transfer

- ShiftAlert does **not** transfer user data to any external server other than the exact IBM On-Call Manager API URL entered by the user.
- ShiftAlert does **not** load remote code, external scripts, or external fonts.
- ShiftAlert does **not** use cookies (`credentials: "omit"` on API requests).

## 4. Data Retention and Deletion

- All locally stored configuration, incident snapshots, and secrets remain on your machine until you clear them in Options, remove the extension from Chrome, or close the browser (when Session-Only Secrets is enabled).
- Uninstalling ShiftAlert removes all extension storage data immediately.

## 5. Chrome Web Store Limited Use Disclosure

ShiftAlert's use of information received from Chrome APIs adheres to the Chrome Web Store User Data Policy, including the Limited Use requirements.

## 6. Contact

For privacy questions or support, please open an issue at [github.com/antonatosn/shiftalert-ocm/issues](https://github.com/antonatosn/shiftalert-ocm/issues) or contact the developer via the support link listed on the Chrome Web Store page.
