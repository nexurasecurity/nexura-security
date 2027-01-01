=== Nexura Security – Malware Scanner, Firewall & 2FA ===
Contributors: nexurasecurity, freemius
Tags: security, malware scanner, malware removal, firewall, two factor authentication
Requires at least: 5.8
Tested up to: 7.2
Stable tag: 1.0.28
Requires PHP: 7.4
License: GPLv2 or later
License URI: http://www.gnu.org/licenses/gpl-2.0.html

Malware scanner, firewall, 2FA, brute force protection and Reinfection Guard. Upgrade to Pro for one-click cleanup, auto-restore and AI repair.

== Description ==

**Nexura Security** is an all-in-one WordPress security plugin that protects your website from malware, hackers, brute-force attacks, and recurring infections.

The free version **finds and reports** threats and blocks attacks. **Nexura Security Pro** goes further and **fixes** them for you: one-click malware cleanup, quarantine, WordPress core auto-restore, AI-assisted file repair, scheduled scans, and WooCommerce protection — so you do not need a developer when your site is hacked.

= 🎬 Watch the Videos =

**Free version: how to secure your WordPress website from hackers, step by step**

https://www.youtube.com/watch?v=IIGpXNCJ63g

**Pro version: how to fix a hacked WordPress site, with AI malware removal**

https://www.youtube.com/watch?v=5zMooW1SFSk

= ⚡ Why Choose Nexura Security =

* **Stop Malware from Returning (Reinfection Guard)** — A dedicated persistence analyzer that finds the hidden backdoors that keep regenerating malware.
* **Engineered for Speed & Low Server Load** — Scans run in small steps in the background, so your visitors do not wait.
* **Zero Database Bloat** — Optimized log retention and automated cleanup prevent your database from ballooning in size.
* **One-Click Instant Lockdown** — Protect your website in under 60 seconds with no complex configuration required.

---

== 🛡️ Free Features ==

**🛡️ Reinfection Guard & Root Cause Analyzer (NEW)**
Finds the hidden persistence tricks hackers use to bring malware back after cleanup:
* **Hidden MU-Plugins:** Uncovers hidden Must-Use scripts planted to reinstall backdoors.
* **Rogue Drop-ins:** Inspects `advanced-cache.php`, `db.php`, and `object-cache.php` for malicious hijackers.
* **Uploads Directory PHP Execution:** Detects and flags unauthorized executable PHP scripts hidden inside media folders.
* **Malicious WP-Cron Persistence:** Checks scheduled tasks for hidden triggers.
* **Database Options & Triggers:** Finds payloads in `wp_options` and MySQL triggers that bring malware back after cleaning.
* **Configuration File Tampering:** Checks `.htaccess`, `.user.ini` and `wp-config.php` for injected code and malicious redirects.
* **Interactive Attack Vector Graph:** Shows how malware is connected across your files and database.

**🔍 Deep WordPress Malware Scanner & Cleaner**
* Scans all core files, plugins, themes, and uploads for backdoors, web shells (WSO, B374k), trojans, eval-base64 obfuscation, phishing scripts, and spam injectors (Balada Injector, Sign1, ClearFake, WP-VCD).
* Displays severity ratings (Critical, High, Medium, Low) with exact file locations and line numbers, so you know exactly what to fix (one-click removal is in Pro).
* Lightweight micro-batch scanner prevents PHP timeouts and server crashes on shared hosting.

**🔥 Web Application Firewall (WAF)**
* Intercepts and blocks OWASP Top 10 web vulnerabilities before WordPress boots, including SQL Injection (SQLi), Cross-Site Scripting (XSS), Remote File Inclusion (RFI), and Local File Inclusion (LFI).
* Loads via `auto_prepend_file`, or from the plugin when your server does not support that.
* **Automated and AI attack defense:** recognizes known attack tools such as ARTEX, and pauses visitors that rapidly probe for secret files or try many attack variations.
* Learning mode lets you test the rules safely before blocking; optional Global Threat Intelligence shares and receives attacker IP reputation.

**🔐 Two-Factor Authentication (2FA) & Login Security**
* Protect your administrator and user accounts with standard RFC 6238 TOTP Two-Factor Authentication.
* Works seamlessly with Google Authenticator, Microsoft Authenticator, Authy, 1Password, and any TOTP app.
* Includes a full-screen QR code onboarding wizard and emergency backup recovery codes.
* Each code works only once, and 2FA cannot be skipped through XML-RPC (apps use Application Passwords).

**🔑 Passkey Login (WebAuthn / FIDO2)**
* Log in with your fingerprint, face, phone screen lock, Windows Hello or a security key (YubiKey) instead of a password.
* Passkeys cannot be phished or guessed, and count as two-factor authentication, so no extra code is needed.
* Add, rename and delete several passkeys per account from the Nexura 2FA page; verified on your own server, with no outside service.

**🔗 Passwordless Magic Link Login**
* Log in securely with a one-time, time-limited magic link sent directly to your verified email address.
* No password to steal or guess.

**🚫 Brute-Force Attack Protection & IP Lockout**
* Stops password-guessing with IP lockout, including attacks on one account from many addresses.
* Customizable failed login thresholds, lockout durations, and IP whitelisting/blacklisting.
* Blocked IP table with one-click unblock.
* Works correctly behind Cloudflare and same-server reverse proxies (nginx, Varnish, LiteSpeed), so one attacker can never lock out everyone.

**🔑 Pwned Password Checker (HaveIBeenPwned Integration)**
* Checks user passwords against billions of leaked credentials using the secure mathematical k-Anonymity model.
* Your real password is never transmitted across the internet. Alerts users instantly if their password is compromised.

**📂 WordPress Core File Integrity Monitor**
* Continuously verifies your WordPress core files against official, clean checksums from WordPress.org.
* Instantly alerts you if critical files like `wp-login.php`, `wp-config.php`, or `index.php` have been tampered with or modified by attackers.

**📁 Root Directory File Integrity Checker**
* Detects unfamiliar and rogue PHP files dropped into your WordPress root directory, where hackers often plant web shells.

**🤖 Anti-Spam CAPTCHA & Bot Defense**
* Block automated spam bots on login pages, user registration, lost password, and comment forms.
* Native integration with privacy-first **Cloudflare Turnstile** and **Google reCAPTCHA v2/v3**.

**🚑 Fatal Error Auto-Heal (White Screen of Death Protection)**
* Uses a WordPress drop-in to catch fatal PHP errors before your site goes down.
* Detects the crashing plugin or theme and isolates it, so you avoid the "White Screen of Death".

**🗄️ Database Security Scanner & One-Click Backup**
* Scans database tables (`wp_options`, `wp_users`, `wp_posts`) for rogue admin users, SEO spam keywords, and malicious scripts.
* Includes a built-in one-click database backup tool so you can create a safe restore point before cleaning malware.

**📊 Real-Time File Upload Scanner**
* Automatically checks all media uploads, plugins, and theme ZIP files for malicious code before they are saved to your server.

**🔍 Google Safe Browsing & Blacklist Monitor**
* Check if your website has been flagged by Google as "Deceptive site ahead" or "Site contains harmful programs".

**🛠️ One-Click Security Hardening**
* Apply WordPress hardening standards instantly:
  * Disable the built-in WordPress theme/plugin file editor.
  * Block PHP execution in the `/wp-content/uploads/` directory.
  * Disable open directory browsing.
  * Block XML-RPC pingback and brute-force vectors.
  * Block REST API username enumeration (`/wp-json/wp/v2/users`).

**⚠️ Automated Security Alert Emails**
* Receive clear email alerts when malware or unauthorized file changes are detected.
* Hourly limits keep your inbox clean during bot attacks.

---

== 🌟 Pro Features — Advanced Protection & Automation ==

**Nexura Security Pro** adds to the free version:

* **Tokenizer-Based Smart Scanner** — Reads PHP code the way PHP does, to find hidden malware that simple pattern scanners miss.
* **Automated Malware Cleanup** — One-click removal of detected malware.
* **AI Repair** — Explains a suspicious file and shows you each change before you approve it.
* **File Recovery** — Brings back deleted WordPress, plugin and theme files that WordPress.org has, also automatically.
* **WordPress Core Auto-Restore** — Downloads clean copies of modified core files from WordPress.org and replaces them.
* **File Quarantine System** — Moves suspicious files to a blocked folder where they cannot run while you review them.
* **Custom Login URL (Hide wp-admin)** — Move your login page to a secret URL to reduce automated login attacks.
* **HTTP Security Headers** — Add Content-Security-Policy (CSP), HSTS, X-Frame-Options, Permissions-Policy, Referrer-Policy, and more. Includes Recommended, Strict, and Custom presets.
* **REST API Security** — Block unauthenticated REST API access and prevent username enumeration via `/wp-json/wp/v2/users`.
* **Enterprise WooCommerce Security Mode** — Stops fake customer registrations, coupon abuse and card testing, while payment gateway webhooks keep working.
* **Vulnerability Audit** — Automatically detects plugins, themes, and WordPress core versions with known CVEs (Common Vulnerabilities and Exposures).
* **Database Optimizer** — Removes post revisions, expired transients, orphaned metadata, and spam comments to improve database performance.
* **Storage Cleanup Scanner** — Safely identifies unused images, PDFs, and orphaned upload files to reclaim disk space.
* **Plugin Conflict Cleaner** — Removes database leftovers of deleted security plugins.
* **Security Trust Badge** — Display a dynamic "Protected by Nexura Security" seal on your website to build visitor confidence.
* **📡 Active Visitor Monitoring** — Live visitor dashboard with charts and bot detection.
* **📌 Visitor Stats Shortcodes** — 5 shortcodes to show live visitor stats anywhere on your site.
* **Scheduled Automatic Scans** — Run malware scans every 2 hours, daily, weekly or monthly.
* **Advanced Audit Logs** — A complete, tamper-evident log of every security event, user login, file change, settings modification, and admin action.
* **Priority Support** — Direct help from the Nexura Security team.

[Upgrade to Nexura Security Pro →](https://nexurasecurity.com)

---

= 🔗 Third-Party Services & External API Connections =

To provide comprehensive security, Nexura Security connects to several trusted third-party services. Most of them are optional. Each entry says what is sent and when:

**1. Cloudflare Turnstile**
*Used for:* Privacy-friendly CAPTCHA on login, registration, comment, and classic checkout forms to stop spam bots.
*Data sent:* Browser fingerprint and interaction data (processed by Cloudflare, never stored by us).
*When:* Only when you enter Turnstile keys in Login Security → CAPTCHA.
*Links:* [Cloudflare Privacy Policy](https://www.cloudflare.com/privacypolicy/) | [Cloudflare Terms](https://www.cloudflare.com/website-terms/)

**2. Google reCAPTCHA**
*Used for:* Alternative CAPTCHA option for login and registration pages.
*Data sent:* Browser data and interaction signals (processed by Google).
*When:* Only when you enter reCAPTCHA keys in Login Security.
*Links:* [Google Privacy Policy](https://policies.google.com/privacy) | [Google Terms](https://policies.google.com/terms)

**3. HaveIBeenPwned API (Pwned Passwords)**
*Used for:* Checking whether a user's password has appeared in known data breaches.
*Data sent:* Only the first 5 characters of a SHA-1 hash of the password (k-Anonymity model). Your actual password is NEVER sent.
*When:* Only when the feature is enabled: when a user logs in, sets or changes a password. Users who can open the dashboard are asked to change a leaked password instead of being locked out.
*Links:* [HaveIBeenPwned Privacy Policy](https://haveibeenpwned.com/Privacy) | [API Terms](https://haveibeenpwned.com/API/v3#Terms)

**4. Google Safe Browsing API**
*Used for:* Checking whether your website has been flagged by Google as containing malware or phishing.
*Data sent:* Your website's URL.
*When:* Only after you enter a Safe Browsing API key: once a day, and when you run a check yourself.
*Links:* [Google Privacy Policy](https://policies.google.com/privacy) | [Safe Browsing Terms](https://developers.google.com/safe-browsing/terms)

**5. VirusTotal API**
*Used for:* Scanning file hashes against 70+ antivirus engines to detect malware.
*Data sent:* Only the SHA-256 cryptographic hash of the file. The actual file is NEVER uploaded.
*When:* Only after you enter a VirusTotal API key, for unknown files found by a malware scan.
*Links:* [VirusTotal Privacy Policy](https://docs.virustotal.com/docs/privacy-policy) | [VirusTotal Terms](https://docs.virustotal.com/docs/terms-of-service)

**6. Nexura Threat Intel Cloud**
*Used for:* Syncing the latest WAF rules, malicious IP blocklists, and malware detection signatures.
*Data sent:* Blocked attacker IP addresses and blocked payload patterns (anonymized). No personal user data is ever collected.
*When:* Only when Global Threat Intelligence is enabled in settings.
*Links:* [Nexura Privacy Policy](https://nexurasecurity.com/privacy-policy) | [Nexura Terms](https://nexurasecurity.com/terms-conditions)

**7. WordPress.org API**
*Used for:* Downloading official WordPress core file checksums for integrity scanning and clean copies of WordPress, plugins and themes for Core Auto-Restore and File Recovery (Pro).
*Data sent:* WordPress version; folder name and version of compared plugins and themes.
*When:* During file integrity checks, and when Core Auto-Restore or File Recovery (Pro) runs.
*Links:* [WordPress Privacy Policy](https://wordpress.org/about/privacy/)

**8. FlagCDN (flagpedia.net) (Pro admin pages only)**
*Used for:* Country flag images on the Pro Geo-Blocking and IP Intelligence pages.
*Data sent:* A two-letter country code in the image address (your browser loads the image). No visitor data is sent.
*When:* Only when an administrator opens those Pro pages. The free version shows flags without loading any image.
*Links:* [FlagCDN Privacy Policy](https://flagpedia.net/privacy-policy) | [FlagCDN Terms](https://flagpedia.net/terms)

**9. Country detection (no outside service)**
Visitor and attacker countries are read only from Cloudflare (when your site really is behind it) or from your web server's own GeoIP module. No IP address is sent to any outside GeoIP service.

**10. External AI Services (Pro Only)**
*Used for:* Analyzing potentially malicious files and auto-generating cleaned code via AI (OpenAI, Anthropic, Google Gemini, or Cloudflare AI).
*Data sent:* When AI analysis is enabled, selected/redacted file content and site URL may be sent to the selected AI provider. AI chat: your question, security score, settings and finding counts.
*When:* Only when you explicitly configure an AI provider and click "Fix with AI" during a malware scan.
*Retention:* Depends on your chosen AI provider and your API key configuration (enterprise API endpoints typically do not train on user data).
*Links:* [OpenAI Privacy](https://openai.com/policies/privacy-policy) | [Anthropic Privacy](https://www.anthropic.com/legal/privacy) | [Google Privacy](https://policies.google.com/privacy) | [Cloudflare Privacy](https://www.cloudflare.com/privacypolicy/)

**11. Cloudflare Published IP Ranges (`cloudflare.com/ips-v4`, `ips-v6`)**
*Used for:* Verifying trusted Cloudflare proxy IP ranges so the firewall and login protection accurately resolve visitor IPs behind Cloudflare.
*Data sent:* Standard HTTP GET request (no personal or site data is sent).
*When:* Synced periodically via WP-Cron.
*Links:* [Cloudflare Privacy Policy](https://www.cloudflare.com/privacypolicy/)

**12. Google Time Header Sync (`google.com`)**
*Used for:* Checking HTTP `Date` header offset for accurate TOTP Two-Factor Authentication time synchronization on servers with clock drift.
*Data sent:* Lightweight HTTP HEAD request (no user data is sent).
*When:* Only when NTP Time Sync is enabled in 2FA settings.
*Links:* [Google Privacy Policy](https://policies.google.com/privacy)

**13. Freemius (Licensing, Updates & Optional Usage Data)**
*Used for:* Managing Pro licenses, trials, checkout and Pro updates, and — only if you opt in — sharing basic usage data to improve the plugin.
*Data sent:* If you opt in or activate a license: your site URL, WordPress/PHP/plugin versions, and the admin email and name you agree to share.
*When:* Only after you opt in on the activation screen, start a trial, or activate a Pro license. You can skip the opt-in.
*Links:* [Freemius Privacy Policy](https://freemius.com/privacy/) | [Freemius Terms](https://freemius.com/terms/)

**14. Nexura Pro Cloud Services (Pro Only)**
*Used for:* Optional off-site Cloud Backups (Cloudflare R2), Pro cleaning signatures, and the optional Cloudflare AI provider.
*Data sent:* Your site URL and Pro license key (to confirm the license); backup archives only if you enable Cloud Backup; redacted file content only when you use Cloudflare AI file repair.
*When:* Only when the matching Pro feature is enabled or used.
*Links:* [Nexura Privacy Policy](https://nexurasecurity.com/privacy-policy) | [Cloudflare Privacy Policy](https://www.cloudflare.com/privacypolicy/)

---

= 📜 Privacy Policy =

**What We Collect:**
Nexura Security does NOT collect any personal data from your website visitors. We do not track users, sell data, or place tracking cookies.

**What We May Report:**
When the WAF blocks a malicious attack, the attacker's IP and the blocked payload pattern may be anonymously reported to the Nexura Threat Intel Cloud to help protect other WordPress sites. **You can disable this at any time** in Settings → Global Threat Intelligence.

**Your Data, Your Control:**
All scan results, logs, and settings are stored locally in your own WordPress database. Nothing is sent to any external server unless you explicitly enable a cloud feature.

**Full Policy:** [Privacy Policy](https://nexurasecurity.com/privacy-policy) | [Terms & Conditions](https://nexurasecurity.com/terms-conditions)

---

== Installation ==

**Automatic Installation (Recommended):**

1. Go to **Plugins → Add New** in your WordPress dashboard.
2. Search for **"Nexura Security"**.
3. Click **Install Now**, then **Activate**.
4. Navigate to the **Nexura Security** menu in your sidebar and run your first free security scan.

**Manual Installation:**

1. Download the plugin `.zip` file from this page.
2. Go to **Plugins → Add New → Upload Plugin**.
3. Select the downloaded zip file and click **Install Now**.
4. Activate the plugin.

---

== Frequently Asked Questions ==

= Is Nexura Security free? =
Yes. Core security features — malware scanning, file integrity monitoring, 2FA, brute-force protection, WAF, hardening, database scanning, and the Reinfection Guard — are free with no usage limits. The free version finds and reports problems; you remove them manually.

= What does Pro add? =
Nexura Security Pro removes threats for you: one-click automated malware cleanup, file quarantine, WordPress core auto-restore, AI-assisted file repair, scheduled automatic scans, WooCommerce security mode, advanced audit logs, and priority support. Every paid plan starts with a 7-day free trial, and your license is managed securely by Freemius.

= Why does WordPress malware keep coming back after cleanup? =
This is one of the biggest frustrations for WordPress site owners. When you delete an infected file, malware often returns within hours or days because hackers plant stealth **persistence mechanisms** across your site:
* **Hidden Must-Use (MU) Plugins** that execute before normal plugins load.
* **Rogue Drop-ins** (like fake `advanced-cache.php` or `db.php`) that hijack requests.
* **Malicious WP-Cron Scheduled Tasks** that silently download fresh malware payloads in the background.
* **Executable PHP scripts** hidden inside deep subdirectories of `/wp-content/uploads/`.
* **Database Options Injections** in `wp_options` containing base64-encoded reinfection scripts.
* **Modified server configs** (`.htaccess`, `.user.ini`, or `wp-config.php`).
Nexura Security's **Reinfection Guard** is specifically engineered to analyze and uncover all these persistence vectors so you can eradicate malware at its root.

= How do I clean a hacked WordPress site for free using Nexura Security? =
1. **Install & Activate:** Install Nexura Security from your WordPress dashboard or upload the zip file.
2. **Run a Deep Malware Scan:** Go to **Nexura Security → Malware Scanner** and click "Start Scan". Nexura will check all core files, plugins, themes, and uploads.
3. **Remove the threats:** Every finding shows the file, line and reason. With the free version you delete or fix those files yourself (back up first). Nexura Security Pro does this with one click: automatic cleanup, quarantine, core-file restore and AI repair.
4. **Run Reinfection Guard:** Navigate to **Reinfection Guard** to audit crons, drop-ins, and persistence vectors to ensure malware cannot regenerate.
5. **Lock Down with 2FA & Hardening:** Enable Two-Factor Authentication (2FA) and One-Click Security Hardening to block future brute-force and exploit attempts.

= How to Fix "Site Ahead Contains Harmful Programs" or "Deceptive Site Ahead"? =
If you see the red Google Chrome warning "The site ahead contains harmful programs", "Deceptive site ahead", or "The site ahead contains malware", your website has been compromised with malware or phishing scripts and blacklisted by Google Safe Browsing. 

To fix this issue:
1. **Scan your site:** Run a Nexura Security deep malware scan to find hidden backdoors, malicious redirects, and infected files.
2. **Clean the malware:** Remove the detected threats by hand (free) or with one-click cleanup (Pro).
3. **Check Reinfection Guard:** Neutralize any scheduled crons or persistence scripts that might reinstall the malware.
4. **Request a Review:** Go to Google Search Console, navigate to "Security Issues", and submit a review request. The warning is usually lifted within 24-72 hours.
Nexura's built-in Google Safe Browsing Check lets you monitor your blacklist status directly from your WordPress dashboard.

= How to Fix "This site may be hacked" Message in Google Search? =
If you see "This site may be hacked" next to your domain in Google Search results, Google has detected SEO spam (like the Japanese keyword hack or Pharma hack) on your site. Nexura Security's deep scanner can find and remove these hidden spam injections so you can request a review and restore your SEO rankings.

= Does Nexura Security protect against PHP 7 and PHP 8 exploits (like CVE-2024-4577)? =
Yes. Nexura Security includes real-time vulnerability checks for PHP versions and its Pre-Boot WAF blocks CGI argument injection and remote code execution payloads (including CVE-2024-4577 and TellYouThePass/Kinsing botnet exploit signatures) before requests reach WordPress core.

= Can it protect my site from AI hacking tools such as ARTEX? =
It makes such attacks much harder, but no plugin can promise 100% protection. The firewall refuses known ARTEX tool names and common SQL injection, web shell and code injection requests, and pauses visitors that quickly probe your site. Login protection, 2FA and passkeys stop password attacks, and the scanner finds planted files and database triggers. These tools mostly break in through outdated plugins and weak passwords, so please also update everything quickly, delete plugins you do not use, and turn on 2FA or a passkey for every administrator.

= Does Nexura Security cause false positives on third-party plugins? =
No. In version 1.0.23, Nexura Security features an intelligent context-aware safe vendor filter for popular frameworks and packages (including Freemius SDK, Composer, Elementor, and WooCommerce). It scans and protects files without generating false alarms on standard development packages.

= Can it clean a hacked WordPress site? =
Yes. The built-in malware scanner detects backdoors, obfuscated code, web shells, and known malware patterns. You can remove detected threats with a single click. For fully automated, zero-touch cleanup and AST tokenization, upgrade to Nexura Security Pro.

= Will it slow down my WordPress website? =
No. Nexura Security uses a micro-batching architecture that runs all scans in small, non-blocking chunks in the background. It utilizes lightweight background scanning, even during a full site scan of 50,000+ files.

= How does Nexura Security compare to Wordfence? =
Nexura Security offers comparable malware scanning, firewall, 2FA, and brute-force protection — but with a significantly lighter performance footprint. Unlike Wordfence, Nexura Security does not insert blocking rows into your database during normal operation, and its WAF uses `auto_prepend_file` to intercept threats at the PHP level before WordPress even loads.

= How does it compare to Sucuri Security? =
Sucuri's core plugin on WordPress.org primarily offers activity auditing and basic hardening. Nexura Security provides a more complete free feature set including a built-in malware scanner, 2FA, brute-force protection, and automated security alert emails — all in one plugin.

= Does it work with WooCommerce? =
Yes. The free version fully protects WooCommerce sites. The Pro version adds WooCommerce-specific protections including anti-card-testing on checkout pages and customer account takeover prevention.

= Does it send my data to external servers? =
Only when you explicitly enable a cloud feature such as Threat Intelligence, Pwned Passwords, or Safe Browsing. All external connections are fully documented in the Third-Party Services section above. By default, everything runs on your own server.

= Is it compatible with other caching plugins? =
Yes. Nexura Security is compatible with all major caching plugins including WP Rocket, W3 Total Cache, LiteSpeed Cache, and WP Super Cache. The WAF and scanner operate at the PHP level and do not interfere with caching behavior.

= Is it compatible with Cloudflare? =
Yes. Nexura Security is fully compatible with Cloudflare proxied sites. The WAF and brute-force protection correctly identify and handle traffic passing through Cloudflare.

= What PHP version is required? =
PHP 7.4 or higher is required. PHP 8.1+ is recommended for the best performance.

= Is it multisite compatible? =
Yes. Nexura Security can be network-activated on WordPress Multisite installations.

= Can I use it on client sites? =
Yes. There are no restrictions on the number of sites you can protect with the free version.

---

== Screenshots ==

1. **Security Dashboard** — Security score, detected issues, scanned files, quick actions and risk trends at a glance.
2. **Issues Detected** — Every finding with its exact file or database location, line number and severity.
3. **Reinfection Guard** — Finds the hidden files, scheduled tasks and database triggers that bring malware back, and shows how they are connected.
4. **Two-Factor Authentication & Passkeys** — Set up an authenticator app with a QR code, or sign in with a fingerprint, face or security key.
5. **Login & Firewall Blocks** — See which addresses are locked out or blocked by the firewall and unblock them with one click.
6. **Security Hardening** — Lock down WordPress with simple switches and check folder permissions.
7. **Malware Scanner** — Scan WordPress core, plugins, themes, uploads and the database for malware.
8. **Settings** — Choose how the firewall works: protecting, learning or off, and set the limits for sign-in attempts.

---

== Changelog ==

= 1.0.28 =
* New: Every threat now explains why it was reported and what to do next.
* New: Attack lists also show what the firewall blocked.
* New: AI Repair shows each change before you approve it (Pro).
* New: File Recovery brings back deleted files, also automatically (Pro).
* Improved: Clear steps for sites that Google marks as unsafe.
* Improved: One-click cleanup removes more types of malware (Pro).
* Improved: Fewer false alarms, clearer texts and charts.
* Fixed: Trust Badge, Database IDS and the automatic cloud backup (Pro).

= 1.0.27 =
* New: Plugins, themes and WordPress are scanned after every install or update.
* New: File Integrity runs by itself and emails you about unexpected changes.
* New: Alert when Google marks your site as unsafe.
* Improved: Works better with WooCommerce checkout, login and CAPTCHA.
* Improved: Fewer false alarms and faster pages.
* Fixed: Known threats stay in the list until they are really gone.
* Fixed: Email alerts could be switched off by saving the settings. Please check this setting.

= 1.0.26 =
* New: Defense against automated and AI attack tools.
* New: Protection against password attacks from many addresses.
* New: Unblock button for addresses blocked by the firewall.
* Improved: Safer cleanup with restore (Pro), and far fewer false alarms.
* Fixed: The firewall now also starts on servers where it did not run before.

= 1.0.25 =
* New: Passkey login with fingerprint, face or security key.
* New: Tested with WordPress 7.2.
* Improved: Stronger malware scanner and firewall with fewer false alarms.
* Improved: More reliable licenses, AI tools, backup and storage cleaner (Pro).
* Security: 2FA can no longer be skipped through XML-RPC, and visitor addresses are correct behind a proxy.

= 1.0.24 =
* Security: Hardened admin pages, settings import and file tools.
* Improved: Updated AI models.
* Fixed: Hardening switches, and 2FA with a custom login URL.

= 1.0.23 =
* Improved: Scan results show file paths and line numbers.
* Improved: Fewer false alarms.

= 1.0.22 =
* Fixed: A critical error on some sites with a trial or license.

= 1.0.21 =
* New: Reinfection Guard finds out why malware keeps coming back.

== Upgrade Notice ==

= 1.0.28 =
Every detected threat now explains why it was reported and what you can do about it.

= 1.0.27 =
Important: known threats no longer disappear from the scan results, new versions of plugins are scanned after each update, and WooCommerce checkout, login and password reset work with CAPTCHA. Please check your email alert setting. Recommended for all users.

= 1.0.26 =
Important update: removes false malware alarms, makes Clean All safe, starts the firewall on sites where it did not run, and adds defense against automated and AI attack tools such as ARTEX. Recommended for all users.

= 1.0.25 =
Adds passkey login. Important security update: closes a 2FA bypass via XML-RPC, fixes visitor IP detection behind proxies and login lockout length, improves the malware scanner and firewall, and makes Pro licenses, trials, AI repair and backups reliable. Recommended for all users.

= 1.0.24 =
Important security and stability update: Hardens admin UI and file remediation, fixes Instant Hardening toggles, Ghost Admin detection, Custom Login + 2FA compatibility, WAF learning mode, and updates AI models and 2026 PHP EOL checks. Recommended for all users.
