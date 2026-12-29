# Changelog

All notable changes to Nexura Security will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.27] - 2026-12-30

### Critical Fixes
- **WooCommerce Checkout & Login CAPTCHA:** Fixed classic WooCommerce checkout accepting orders with missing details when WooCommerce Security was on, and fixed CAPTCHA blocking classic checkout orders, My Account login, and password resets when CAPTCHA keys were saved (CAPTCHA is now shown on these forms and renewed after each mistake).
- **Media Upload False Positives:** Fixed ~1 in 160 ordinary images being rejected on upload as "PHP inside media file" due to three random bytes resembling a PHP tag; real hidden code is still blocked.
- **Unused Image Finder (Pro):** Now recognizes images in third-party plugin galleries, variation galleries, WPBakery, Elementor, short descriptions, reviews, sliders, settings, and theme files, re-checks before moving files, and runs much faster on large shops.
- **Threat Intelligence Rules:** Excluded unsuitable cloud rules that flagged ordinary files of paid plugins (e.g., Elementor Pro) as "High" risk; cloud rules never replace built-in rules.
- **Known Threats Persistence:** Smart Scan and plugin updates no longer remove known threats from the list while files are still infected; one full scan runs in the background after the update.
- **Force SSL & www Redirects:** Fixed "403 Forbidden" on non-www domains when Force SSL is enabled with a `www` site address (including behind Cloudflare and other proxies); existing `.htaccess` rules are corrected automatically.

### New Features & Improvements
- **Automatic Post-Install/Update Scan:** Every plugin, theme, or WordPress version is scanned shortly after installation or update, with email alerts if dangerous code is found.
- **Automated File Integrity:** Records a baseline and checks it daily in small shared-hosting-friendly steps, emailing about PHP files added or changed outside normal updates (files matching WordPress.org are accepted).
- **Safe Browsing & Setup Alerts:** Added email alerts when Google Safe Browsing flags the site as unsafe, a short setup guide on the dashboard of new sites, a CAPTCHA tab in Login Security, and a dashboard notice when WP-Cron has stopped.
- **Performance:** Reduced database queries by ~20 per page on WordPress 6.4+.

### Bug Fixes & Accuracy
- **CAPTCHA & Firewall:** Disabled, unconfigured, or unreachable CAPTCHAs no longer block customers; Google reCAPTCHA v3 no longer stops WooCommerce login; firewall request limits no longer block busy shops behind unknown proxies, and uncertain-reputation visitors are not refused when no CAPTCHA is configured.
- **WooCommerce Limits (Pro):** Card testing limits now count only failed payments (excluding forgotten fields and cash on delivery) and protect block checkout; coupon, registration, login, and request limits suit shared mobile network IPs and expire on time.
- **Scanner Accuracy:** Page builder JS files (e.g., Essential Addons, Elementor) in `uploads` are judged by their code rather than flagged as "Suspicious Executable Upload"; old false alarms are cleared after update.
- **Account, Settings & Logs:** Fixed Pro Account page showing "FREE" and hiding "Upgrade" when licensed, Pro pages staying at "Loading..." after license expiry, email alerts toggle resetting on settings save, Free-copy deletion wiping Pro settings/schedules/quarantine, and firewall "failed to open stream" entries in WooCommerce logs.

---

## [1.0.26] - 2026-12-26

### New Features & Defense
- **Automated & AI Attack Defense:** Added defense against automated and AI attack tools (such as ARTEX), detecting known tool signatures, SQL that writes files/triggers/users, rapid probing for secret or missing files, and repeated attack variations (verified search engines are never stopped).
- **Distributed Brute-Force Protection:** Added protection against password attacks targeting a single account from many IP addresses; the account is never locked, and previously used owner addresses keep the normal limit.
- **Database & Trigger Scanning:** Malware scan now reports MySQL triggers that modify users, settings, or content, as well as database logs written inside the website (harmless plugin triggers are marked as "review" only).
- **Blocked IP Management:** Login Security now displays IP addresses blocked by the firewall with a one-click Unblock button.

### Security Hardening & Accuracy
- **Scanner Accuracy & Security:** Removed false alarms on Nexura's own data/firewall files, firewall loaders of other known security plugins, `.htaccess` backups, WordPress/Elementor caches with YouTube videos, other apps on the same hosting, and `exit`-only files (old false alarms are cleared automatically). Firewall loaders are now trusted only when their complete code is verified.
- **WAF Fallback Startup:** On new installations and servers that ignore `auto_prepend_file`, the firewall now starts automatically from the plugin instead of waiting for settings to be saved.
- **Proxy & Crawler Handling:** Behind an unconfigured proxy or CDN, one attacker can no longer ban all visitors. Lockout messages show the real lockout time, and legitimate SEO/search crawlers (Ahrefs, Semrush, Baidu, Petal, etc.) are no longer treated as attackers.
- **Whitelist & REST API Hardening:** Fixed whitelist support on Windows servers, symlinked folders, and database items; fixed the "Restrict REST API" hardening option so shops, forms, and embeds remain available to visitors.

### Bug Fixes & Pro Improvements
- **Safe Cleaning & Undo (Pro):** Clean and Clean All now re-check every finding first, never delete core, configuration, or merely unusual files, and keep a snapshot so deleted files can be restored. Database cleaning now properly cleans reported items with an undo copy, and normal posts with videos or embeds are no longer changed to drafts.
- **Ghost Admin & User Protection:** Administrators promoted on the Users page or present after a site move/restore are no longer demoted by the hidden administrator check. Pro customer/member accounts with usernames containing words like "test" or "admin" are no longer blocked after registration (affected accounts are released automatically), and unapproved admin accounts send an alert with approve/delete options under Database IDS.
- **Reinfection Guard & Dashboard:** Reinfection Guard no longer reports "Critical" for scheduled tasks left behind by removed plugins, and harmless findings no longer add up to a high score. Dashboard now counts critical findings with high-risk findings, and cards fit properly on smaller laptops.
- **SSL, Analytics & Privacy (Pro):** Replaced the self-signed SSL generator with real site certificate monitoring and 14-day expiration alerts. WAF Analytics now displays real blocked requests, countries, and recent attacks (removed placeholder numbers and simulated CPU chart). Privacy & Data now supports shortened IPs in logs, log retention, personal data export/erasure, and log deletion.
- **AI Chat Context (Pro):** AI chat now has context of your security score, settings, and finding counts for tailored responses.
- **Server & Uninstall Fixes:** Folder permissions are no longer flagged as insecure on Windows servers, and deleting all plugin data on uninstall now also removes login data stored with user accounts.

---

## [1.0.25] - 2026-12-16

### New Features & Compatibility
- **Passkey Login (WebAuthn / FIDO2):** Added free server-verified passkey login (fingerprint, face, screen lock, or security key) on the Nexura 2FA page and login screen, which also satisfies 2FA.
- **Compatibility:** Tested with WordPress 7.2 "Vince" and PHP 8.x.
- **Pro Trial:** Added a "7-day free trial" link on Pro feature pages.

### Security Hardening
- **2FA & Auth Hardening:** Closed a 2FA bypass via XML-RPC password login (Application Passwords continue working), enforced single-use 2FA codes, and hardened "remember this device" cookies against database-copy forgery.
- **Reverse Proxy IP Detection:** Fixed visitor IP detection behind same-server reverse proxies (nginx, Varnish, LiteSpeed) using shared, spoof-safe IP detection across all features.
- **Privacy:** Removed external GeoIP service calls and flag image loading from the dashboard; country data now comes only from Cloudflare or the server's GeoIP module.
- **Pro Security Fixes:** Community learning rules can no longer hide strong detections, "mark as safe" decisions remain local, learning DB queries are throttled to once per 12 hours, and shared blocklist reports are restricted to licensed sites without slowing down visitors.

### Malware Scanner & Firewall
- **Malware Scanner:** Added detections for user-input execution/includes, shell backticks, dangerous callbacks, uploader backdoors, hidden admin creation, split/hex-encoded function names, PHP hidden in images/icons, and malicious `.htaccess`/`.user.ini` rules.
- **Scanner Coverage & Reliability:** Scans all PHP-executable extensions, `mu-plugins`, and fake images; prevents Smart Scan from skipping back-dated files (forcing a full scan at least every 7 days); applies bundled signatures to real-time/single-file checks; skips crashing files for manual review; and reduces false positives.
- **Firewall (WAF):** Added blocking for pipe/subshell command injection, Log4Shell/JNDI, `php://`/`phar://` stream abuse, PHP object injection, and additional PHP extensions in uploads; reduced false blocks on normal text, searches, and reviews; and fixed Learning mode so it only logs.

### Bug Fixes & Pro Improvements
- **Pro Licensing & Integrity:** Pro licenses and trials are now verified by Freemius only, and removed the remote file-integrity check that caused false modification warnings after updates.
- **AI Repair (Pro):** Fixed Claude, OpenAI GPT-6, and Gemini API requests (temperature settings, response parsing, header auth, and automatic migration of retired models).
- **Email, Backup & DB Scanner (Pro):** Security alert emails and DB scan alerts now use the site's own mailer with proper hourly rate limiting; Cloud Backup uses the real license without exposing it in the browser; and DB malware scanner batches posts/meta to prevent OOM errors.
- **Upgrade & Free/Pro Switching:** Automatic DB table and protected folder updates on plugin upgrade; early-boot firewall and scanner now handle Free-to-Pro switching cleanly.
- **Storage Cleaner & DB Optimizer (Pro):** Improved in-use image detection, Cleanup Bin collision/restore safety, Apache 2.4 protection, orphaned comment/term cleanup, `.htaccess` restore safety in subdirectories, and WordPress 6.6+ indexing compatibility.
- **General Fixes:** Fixed Privacy Engine fatal error when Pro is inactive, login lockout duration, reCAPTCHA compatibility with the WordPress mobile app/Jetpack, magic link resilience against email scanners, leaked-password admin lockout, and Geo-Blocking with server GeoIP modules.

---

## [1.0.24] - 2026-11-22

### Security Hardening
- **Scanner & Import Hardening:** Eliminated dynamic PHP file loading in the malware scanner in favor of inline heuristic scanning, and added strict option allowlist/denylist sanitization to JSON settings import.
- **Admin UI XSS Hardening:** Hardened admin UI against Stored/DOM XSS across scan results, logs, active monitoring, diff viewer, dashboard GeoIP, WAF analytics, and AI chat.
- **Remediation & Deserialization Hardening:** Added strict `ABSPATH` boundary checks, core option deletion protection, and config file allowlists in Reinfection Remediator and File Diff Viewer; hardened `unserialize()` with `allowed_classes => false`.
- **Network, Cookie & Rate Limit Hardening:** Verified Cloudflare CIDR ranges before trusting `CF-Connecting-IP` headers to prevent IP spoofing, switched webhook delivery to `wp_safe_remote_post()`, added `Secure`/`HttpOnly`/`SameSite` cookie flags, and added rate limiting to the visitor tracker endpoint.

### Critical Bug Fix & Bug Fixes
- **Critical Fix:** Fixed a pre-boot WSOD issue in the legacy WAF fallback path (`vendor/nexura-sys/src/nexura-waf.php`) for sites upgrading from older versions.
- **Bug Fix:** Fixed Instant Hardening toggles failing due to `sanitize_key()` lowercasing, fixed Ghost Admin Protection strict integer/string mismatch that could demote newly created admins, and fixed 2FA 403 blocks when Custom Login URL is active.
- **Bug Fix:** Fixed Fatal Error drop-in theme reset edge case, broken class namespaces in Pro file manager/auto-fixer/logger, hardcoded plugin directory path in AI Auto-Fixer, broken DB IDS menu slug, Security Score option checks, Cloudflare IP sync path mismatch, PHP 8.x cron array warnings, and complete cron cleanup on deactivation.

### AI, Scanner & Compliance Updates
- **AI & Scanner Updates:** Updated retired/deprecated AI models (Claude, Gemini, OpenAI, and Cloudflare Workers AI) with automatic migration for existing saved settings; updated PHP EOL vulnerability checks for 2026 standards (PHP 8.1/8.2 EOL); fixed WAF learning mode handling and reduced SQLi comment false positives.
- **Compliance:** Updated Third-Party Services disclosures in `readme.txt` and ensured Reinfection Guard Free-tier consistency.

---

## [1.0.23] - 2026-10-26

### Features & Enhancements
- **Feature / UX Enhancement:** Improved Scan Results table to clearly display affected file and database paths, line numbers, and threat types for free users, allowing seamless manual investigation and remediation.
- **Enhancement:** Enhanced false-positive filtering for safe vendor packages (Freemius SDK, Composer, Squizlabs) to prevent false alerts on clean vendor files.
- **Enhancement:** Hardened root script detection to only flag `.sh`, `.phar`, and `.py` scripts when placed directly in the WordPress root directory (`ABSPATH`).

### Security Hardening & Bug Fixes
- **Bug Fix:** Fixed defacement regex pattern to prevent false alarms on innocent code comments containing "owned by".
- **Security Hardening:** Updated Vulnerability Scanner PHP checks to flag End-of-Life PHP versions (< 8.0) and warn against unpatched vulnerabilities (CVE-2024-4577).
- **Compliance:** Ensured 100% adherence to WordPress.org Plugin Guidelines for clean admin UI and unobtrusive upgrade options.

---

## [1.0.22] - 2026-10-06

### Critical Bug Fix
- **Critical Fix:** Fixed a fatal error ("There has been a critical error on this website") on sites with an active trial or license running the WordPress.org version, caused by loading Pro files that are not included in the free build.

---

## [1.0.21] - 2026-10-05

### Major Feature & Enhancements
- **Major Feature (Free):** Added Reinfection Guard & Root Cause Analyzer to detect why WordPress malware keeps returning after cleanup. Scans hidden MU-plugins, rogue drop-ins, unauthorized uploads PHP scripts, database persistence, and configuration tampering.
- **Feature:** Added dynamic PHP Reflection and Active Plugin Registry analysis for WP-Cron persistence checks, providing 100% false-positive free compatibility across 60,000+ third-party WordPress plugins.
- **Enhancement:** Added responsive dark cybersecurity dashboard for Reinfection Guard with 10-item pagination, instant search filtering, and interactive Cytoscape attack vector map.
- **Enhancement:** Added shared hosting safeguards and timeout protection for deep uploads directory scanning.
- **Enhancement:** Integrated Freemius SDK licensing directly with Reinfection Guard evidence access controls.

---

## [1.0.20] - 2026-09-28

### Security Hardening, Anti-Email-Storm & Bug Fixes
- **Critical Fix / Security Hardening:** Implemented Anti-Email-Storm Protection and Smart Rate Limiting in `Alert_System` to prevent servers from exhausting 100% hourly email quotas and getting blocked by hosting providers during botnet and brute-force attacks.
- **Feature:** Added configurable Hourly Email Rate Limit (default 5 emails/hour) with automated transient digest queue buffering.
- **Enhancement:** Added Brute-Force Alert Smart Policy with 15-minute cooldown, filtering out random botnet dictionary scans while preserving instant alerts for attacks targeting actual administrator accounts.
- **Bug Fix:** Fixed Visitor Tracker anomaly speed detection to apply a 1-hour cooldown transient and strict severity gating, preventing rapid email loops on fast browsing or web crawlers.
- **Bug Fix:** Added 24-hour source deduplication to Real-Time Scanner option hooks to prevent recurring alert emails on dynamic option updates.
- **Bug Fix:** Prevented duplicate alert emails on scan completion by dispatching webhooks instead of double emailing.
- **Bug Fix:** Protected Auto-Heal Drop-in crash notifications and Scheduled Scan reports with hard cooldown limits to eliminate email loops during site recovery.

---

## [1.0.19] - 2026-09-15

### Security Hardening, Enhancements & Bug Fixes
- **Security:** Added 2026 modern JS malware signatures to detect obfuscated arrays (Balada Injector, Sign1) and dynamic script injections (ClearFake).
- **Security:** Expanded PHP backdoor signatures to block modern WP action hook droppers, variable function evasions, and known webshells (WSO, B374k).
- **Enhancement:** Added a "Clean All Logs" button to the IP Intelligence page, complete with a custom modal, to allow users to easily clear local or staging brute force logs.
- **Bug Fix:** Fixed a UI glitch in the loading button icon by switching from Dashicons to the plugin's native spinner.
- **Bug Fix:** Resolved a false-positive issue in the Plugin Conflict Cleaner where WooCommerce's Jetpack dependencies caused continuous false alerts.
- **Bug Fix:** Fixed a bug in the File Snapshots viewer where the PRO verification logic incorrectly hid snapshots for users with an active lifetime license.
- **Bug Fix:** Resolved a critical bug where malware scans would crash at 96% with a 500 error if the server's `mail()` function was disabled or misconfigured.

---

## [1.0.18] - 2026-09-10

### Security Hardening, Fixes & Enhancements
- **Security Hardening:** Upgraded security-sensitive MD5 hashes to SHA-256 (CAPTCHA cookies and core file restorer) to prevent cryptographic collisions.
- **Security Hardening:** Fixed XML-RPC payload inspection to decode HTML/XML entities, catching obfuscated attack strings.
- **Security Hardening:** Switched Remember Device cookie to use `SameSite=Strict` and constant-time `hash_equals()` comparison.
- **Bug Fix:** Removed infinite redirect loop caused by conflicting `wp_login` actions with third-party separate-prompt 2FA.
- **Bug Fix:** Prevented fatal errors on deleted users during 2FA login checks.
- **Bug Fix:** Handled object cache compatibility by switching scan caching to the WordPress Transient API.
- **Bug Fix:** Removed deprecated `FILTER_SANITIZE_URL` usage for WAF log tracking.
- **Enhancement:** Added a visual warning banner when 0 recovery codes are remaining for Two-Factor Authentication.
- **Enhancement:** Improved multiple hardcoded strings to be properly translatable (i18n) and corrected escaping (`esc_js`, `esc_html__`).
- **Code Health:** Verified that Nexura Security is not affected by the deprecated `WP_Http_Curl` class, as the core does not use it.

---

## [1.0.17] - 2026-09-07

### Professional Report & Malware Remediation
- **New Feature:** Redesigned Security Reports layout featuring an Executive Summary, visual metric blocks, and actionable remediation advice.
- **New Feature:** Introduced Malware Scanner File Whitelisting to safely exclude known benign files from subsequent scans.
- **Enhancement:** Activated Premium features by default for a streamlined deployment experience.
- **Bug Fix:** Resolved a path validation error that prevented secure downloading of .sql.gz database backups.
- **Bug Fix:** Addressed a restriction issue preventing wp-config.php from loading in the Malware Scanner Editor during remediation.
- **Bug Fix:** Optimized malware cleanup routines to strip residual, empty <script> tags after payload removal.
- **Bug Fix:** Refined PHP payload extraction to prevent syntax errors caused by consecutive PHP opening tags.

---
## [1.0.16] - 2026-09-05

### WAF Production Hardening & False-Positive Fixes
- **Security:** Removed early-bootstrap cookie fallback for WAF admin exemptions to prevent forged cookie bypass.
- **Security:** Removed X-Real-IP private IP fallback; now strictly requires explicit `trusted_proxies` configuration.
- **Security:** Redacted WAF block reasons from JSON and HTML responses to prevent attacker information leakage.
- **Security:** Implemented atomic temp-file + rename operations for strikes.json and banned_ips.json to prevent race conditions.
- **Security:** Added explicit Cloudflare IP validation before trusting CF-IPCountry for Geo-blocking.
- **WAF Tuning:** Tightened SQLi Boolean rule to reduce false positives on REST API and WooCommerce endpoints.
- **WAF Tuning:** Removed legitimate uptime monitors (curl, python-requests) from malicious bot list and added known scanners (nuclei, nikto, sqlmap).
- **WAF Tuning:** Added score floor rules (Tier 60/80) to ensure single-payload attacks (XSS, Path Traversal, Exec) bypass context discounts.
- **Bug Fix:** Fixed infinite sliding window bug in APCu rate limiter; now uses a true fixed-window pattern.
- **Bug Fix:** APCu banned IP cache now explicitly validates 30-day expiry to prevent stale bans.
- **Enhancement:** Added fail-open error logging for WAF exceptions to aid diagnostics without crashing the site.

---

## [1.0.15] - 2026-09-04

### Critical Fixes & Stability
- **No More "Website Down" (HTTP 500):** Fixed a critical issue on CGI/FastCGI hosting environments (like Bluehost, HostGator, and SiteGround) where enabling the WAF caused server crashes. The firewall directive is now only applied when running natively as an Apache module.
- **Pro Server Lock Safety:** Applied the same Apache module detection safeguard to the Server Lock feature to ensure maximum compatibility.
- **Settings Toggle Fix:** Resolved a UI issue in Settings where the "Global Threat Intelligence" toggle switch was not functioning properly.

### Security Enhancements
- **Smart Auto-Recovery:** Introduced a new safety net. If a newly applied security rule written to `.htaccess` causes a server error, the plugin now automatically detects it via a background loopback check and restores the previous safe state within seconds!
- **Upgraded Comment Spam Blocker:** We've added 8 new domains (`shorturl.fm`, `t.ly`, `goo.su`, `qrco.de`, `bit.do`, `cutt.us`, `shorte.st`, `adf.ly`) actively used by spambots to our URL blocklist.

---

## [1.0.14] - 2026-09-03

### Enterprise WooCommerce Security & Protection
- **WooCommerce Security Module:** Complete overhaul providing granular protection against Checkout Abuse, Cart/Coupon spam, and Fake Registrations using Honeypots and advanced Rate Limiting. Blocks WooCommerce REST API scraping and account enumeration, while automatically whitelisting legitimate webhooks from Stripe, PayPal, and Mollie.

### Advanced WordPress Malware Scanner
- **Deep Database Scanner:** The malware scanner now scans deep inside `wp_options`, `wp_postmeta`, `wp_usermeta`, and Custom Tables for hidden JavaScript injections, encoded PHP, SEO spam, and backdoor iframes.
- **Advanced Backdoor Detection:** Completely overhauled our malware signature engine! The new system is highly optimized, fully transparent, and now includes enhanced detection rules for the latest WordPress malware variants (including WP-VCD).

### Performance & Site Maintenance
- **Database Optimization & Log Retention:** Added automatic WP-Cron log cleanup with customizable retention policies (7 days to 1 year) to prevent your WordPress database from ballooning in size.
- **Ultra-Fast Local Geo-Blocking:** Integrated the industry-standard MaxMind GeoLite2 database! Enjoy lightning-fast country detection natively on your server, acting as a robust fallback for sites not using Cloudflare.

### Security Hardening & Access Control
- **Hardened Filesystem Operations:** Introduced a 3-layer security model for advanced filesystem operations (like `chattr`). Now strictly opt-in, properly capability checked, and fully audited.
- **Centralized Permission Engine:** Upgraded access controls across 30+ files to use a new centralized `Nexura_Security::can_manage_security()` method, making the WordPress security plugin more reliable and extensible.
- **Hardened Passwordless Logins:** Magic Link authentication is now even more secure with strict account-level rate limiting and ultra-secure session handling to prevent brute-force abuse.

---

## [1.0.11] - 2026-08-25

### Major New Features
- **Vulnerability Scanner:** Added automated scanning for known vulnerabilities (CVEs) in installed plugins and themes.
- **Security Audit Logs:** Comprehensive tracking of user actions, login attempts, and security events with a dedicated UI.
- **Security Headers Manager:** Implement critical HTTP security headers (HSTS, X-Frame-Options, CSP, X-XSS-Protection) with one click.
- **Advanced DB Security & Cleanup:** New Safe Cleanup module to optimize the database, remove orphan data, and clear out malicious transients or spam.
- **Cron Job Auditor:** Monitor and audit WordPress scheduled tasks (Crons) to detect hidden malicious jobs or performance bottlenecks.
