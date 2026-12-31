=== SiteShield Security (working title) ===
Contributors: Sahan Madushanka
Tags: security, firewall, login, malware, spam
Requires at least: 6.0
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 0.2.2
License: GPLv2 or later

Lightweight general WordPress security. No front-end CSS/JS for visitors; scans run chunked in the background.

== Description ==
Phase 1 (general WordPress security): dark command-center dashboard (16 sections, Dark/Light switch, weighted score) with real site data, login limits/lockout, TOTP 2FA, honeypot, custom login/registration URLs, report-only-first firewall (SQLi/XSS/traversal/upload probes), IP allow/block lists, bulk country blocking, hardening checks with one-click fixes, spam filter + quarantine, malware scan (core checksums, uploads, database) with Clean/quarantine/repair, content-integrity (defacement) monitor, updates + vulnerability matching against a slim index, users/roles audit, activity log, email alerts and WhatsApp via provider webhook.

Honest limits: no plugin alone can promise 100% protection. Large DDoS floods need a CDN/host. WhatsApp needs a provider webhook. Country detection needs a CDN header or provider filter. Vulnerability data needs your index server (Wordfence Intelligence key stays server-side).

Phase 2 (later): WooCommerce Checkout Guard, Multi-Vendor Guard.

== Installation ==
Upload the ZIP via Plugins > Add New > Upload, activate, open SiteShield in wp-admin. Firewall starts in report-only mode.

== Changelog ==
= 0.2.2 =
Demo-parity UI + speed release: dashboard rebuilt to match the approved prototype across all 16 sections (branded sidebar with badges/collapse/score footer, site top bar with Dark/Light switch, bell and Run quick scan, page titles/subtitles, pill sub-tabs, stat cards, charts, who-is-visiting lists, Manrope typography, Dark + Light). Lag fixes: score/inventory/badge/log-count caching, no remote calls on tab load (abandoned-plugin, SSL and DNS checks run in background), font preload. Real data only; unavailable items labelled.

= 0.2.1 =
Fix release: (1) third-party WordPress admin notices (e.g. WoodMart/TGMPA "theme recommends Contact Form 7") now sit full-width in a dedicated notices zone above the dashboard instead of being squeezed inside Overview cards — moved, never hidden, dismiss still works; (2) dark-mode invisible text fixed — card headings and all dashboard text colours audited for contrast in Dark and Light; (3) dashboard font now matches the approved prototype: Manrope + IBM Plex Mono bundled locally in the plugin (SIL OFL 1.1, licences in assets/fonts/), admin screens only, no external font requests.

= 0.2.0 =
Roadmap v2 release: new 16-section sidebar dashboard with Dark/Light colour switch and weighted score engine (failed vs not-checked-yet separated); permissions fix now reports honestly per item; SITE ONLINE green/black and SITE OFFLINE red/black pills; plain "Vulnerability data: not connected yet" label; plugin/theme code scan with confidence levels, scan history and quarantine restore; WAF RCE/LFI/SSRF/CSRF patterns, custom rules, strict mode, JSON body inspection; emergency recovery link, per-account lockout, session list/revoke, application-password control, maths check after failed logins; fake-crawler verification; file-integrity baseline for plugins/themes/wp-config/.htaccess; database audit (rogue-admin review, capabilities, cron, widgets); salts/debug.log/CSP report-only checks; search/admin-ajax rate limits and spike alerts; SSL certificate + DNS checks; searchable/exportable activity log with lifecycle events; guided incident checklist with report export and salt rotation; hidden-link/spam-page scan; weekly email summary and report export. WooCommerce protection remains Phase 2. Vulnerability index server, WhatsApp provider and country GeoIP source remain not connected until configured.

= 0.1.1 =
Scan findings are now easy to find: Overview banner + clickable timeline/activity entries ("View issue") jump to Malware → Scan findings; scan log and alert email/WhatsApp include the finding breakdown (title + file/post); each finding explains severity, what it is and recommended action; Info notes (e.g. checksum check skipped) are no longer counted as issues in badge/banner/score.

= 0.1.0 =
First test build.
