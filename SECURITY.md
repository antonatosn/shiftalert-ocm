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
- Potential impact (e.g., credential exposure, PAC script injection, XSS, unintended host access, or secret leakage in logs/exports)
- Suggested fix or mitigation, if any

> **Important:** Never include real IBM On-Call Manager API keys, proxy passwords, or live corporate incident payloads in any report or screenshot.

## Response Targets

- **Acknowledgement:** Within 3 business days
- **Initial triage & severity assessment:** Within 7 business days
- **Remediation & coordinated disclosure:** Patches will be released as soon as verified, followed by a published GitHub Security Advisory once users have a fixed release available.

## Security Architecture Summary

- Strict Manifest V3 Content Security Policy (`script-src 'self'; object-src 'self'`) with zero remote code.
- Credentials stored exclusively on-device (`chrome.storage.local` or optional `chrome.storage.session`), never in `chrome.storage.sync`.
- API requests omit browser cookies (`credentials: 'omit'`) and never leak custom reverse-proxy credentials to unrelated hosts.
- Host-scoped PAC generation validates hostnames strictly and routes all non-OCM browser traffic `DIRECT`.
- Diagnostics export redacts passwords, Basic/Bearer authorization headers, and reverse-proxy header values automatically.
