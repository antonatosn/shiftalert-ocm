# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using GitHub Private Vulnerability Reporting:

- **Report privately:** [Open a private security advisory](https://github.com/antonatosn/shiftalert-ocm/security/advisories/new)

Please include as much of the following as possible:

- Affected extension version and Chrome version / OS
- Clear reproduction steps or proof-of-concept
- Potential impact (e.g., credential exposure, ReDoS, XSS, unintended host access, or secret leakage in logs/exports)
- Suggested fix or mitigation, if any

> **Important:** Never include real IBM On-Call Manager API keys or live corporate incident payloads in any report or screenshot.

## Response Targets

- **Acknowledgement:** Within 3 business days
- **Initial triage & severity assessment:** Within 7 business days
- **Remediation & coordinated disclosure:** Patches will be released as soon as verified, followed by a published GitHub Security Advisory once users have a fixed release available.

## Security Architecture Summary

- Strict Manifest V3 Content Security Policy (`script-src 'self'; object-src 'self'`) with zero remote code and zero `proxy`/`webRequest` permissions.
- Credentials stored exclusively on-device (`chrome.storage.local` or optional `chrome.storage.session`), never in `chrome.storage.sync`, and strictly bound (fail-closed) to the configured API origin.
- API requests require HTTPS (loopback HTTP allowed for local dev), enforce granted Chrome host permissions uniformly, omit browser cookies (`credentials: 'omit'`), block HTTP redirects without forwarding credentials (allowing HTTP 303 POST acks without following `Location`), and stream-bound responses to 5 MiB.
- Alert-rule regular expressions execute in linear time via `re2js` (Google RE2) with strict schema validation on save and import.
- Diagnostics export runs inside the background service worker to redact stored passwords, API key names, and Basic/Bearer authorization headers automatically.
