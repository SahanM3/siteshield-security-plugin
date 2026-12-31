<p align="center"><img src="assets/logo.png" alt="SiteShield logo" width="160"></p>

# SiteShield Security (working title)

Lightweight, plain-language WordPress security for non-technical site owners.

**Status:** early development (0.2.2), tested on local WordPress. Not yet on WordPress.org. Use on a test/staging site first.

## What it does
- 16-section dashboard (Dark/Light) with weighted security score — failed checks separated from "Not checked yet", every count opens its exact breakdown
- Login protection: lockout, TOTP 2FA, honeypot, custom login/registration URLs, emergency recovery link
- Firewall (report-only first): SQLi/XSS/traversal/RCE/LFI/SSRF/CSRF-style patterns, IP allow/block, bulk country rules, rate limits, custom rules
- Malware scanner: core checksums, plugin/theme/uploads/database scan, confidence levels, quarantine + restore, backup-first Clean
- File integrity baseline, database audit, hardening checks with honest one-click fixes
- Bot/spam protection, fake-crawler verification, searchable activity log, guided incident checklist, weekly email summary

## Honest limits
No plugin alone can promise 100% protection. Large DDoS floods need a CDN/host. Vulnerability data, WhatsApp alerts and country detection need external services configured (labelled "not connected yet" until then). WooCommerce protection is Phase 2.

## Performance rules
Zero front-end CSS/JS for visitors by default. Deep scans are scheduled and chunked. No remote calls on dashboard tab load.

## Install (test site)
Download the release ZIP, then WordPress admin → Plugins → Add New → Upload Plugin → Activate. Firewall starts in report-only mode.

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md) — please do not open public issues for vulnerabilities.

## Licence
GPL-2.0-or-later. Bundled fonts Manrope and IBM Plex Mono are SIL OFL 1.1 (licences in `siteshield/assets/fonts/`).

## Maintainer
Developed and maintained by **Sahan Madushanka**
