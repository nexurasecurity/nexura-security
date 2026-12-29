=== Nexura Security – Malware Scanner, Firewall & 2FA ===
Contributors: nexurasecurity, freemius
Tags: security, malware scanner, malware removal, firewall, two factor authentication
Requires at least: 5.8
Tested up to: 7.2
Stable tag: 1.0.27
Requires PHP: 7.4
License: GPLv2 or later
License URI: http://www.gnu.org/licenses/gpl-2.0.html

Malware scanner, firewall, 2FA, brute force protection and Reinfection Guard. Upgrade to Pro for one-click cleanup, auto-restore and AI repair.

== Description ==

**Nexura Security** is an all-in-one WordPress security plugin that protects your website from malware, hackers, brute-force attacks, and recurring infections.

The free version **finds and reports** threats and blocks attacks. **Nexura Security Pro** goes further and **fixes** them for you: one-click malware cleanup, quarantine, WordPress core auto-restore, AI-assisted file repair, scheduled scans, and WooCommerce protection — so you do not need a developer when your site is hacked.

= ⚡ Why Choose Nexura Security =

* **Stop Malware from Returning (Reinfection Guard)** — A dedicated persistence analyzer that finds the hidden backdoors that keep regenerating malware.
* **Engineered for Speed & Low Server Load** — Smart micro-batching technology processes scans smoothly in the background without CPU spikes or slowing down your visitors.
* **Zero Database Bloat** — Optimized log retention and automated cleanup prevent your database from ballooning in size.
* **One-Click Instant Lockdown** — Protect your website in under 60 seconds with no complex configuration required.

---

== 🛡️ Free Features ==

**🛡️ Reinfection Guard & Root Cause Analyzer (NEW)**
Finds the hidden persistence tricks hackers use to bring malware back after cleanup:
* **Hidden MU-Plugins:** Uncovers hidden Must-Use scripts planted to reinstall backdoors.
* **Rogue Drop-ins:** Inspects `advanced-cache.php`, `db.php`, and `object-cache.php` for malicious hijackers.
* **Uploads Directory PHP Execution:** Detects and flags unauthorized executable PHP scripts hidden inside media folders.
* **Malicious WP-Cron Persistence:** Dynamically inspects scheduled cron tasks and callbacks to identify hidden persistence triggers.
* **Database Options & Triggers:** Finds payloads in `wp_options` and MySQL triggers that bring malware back after cleaning.
* **Configuration File Tampering:** Audits `.htaccess`, `.user.ini`, and `wp-config.php` for unauthorized directives, auto-prepend injections, or malicious redirects.
* **Interactive Attack Vector Graph:** Visualizes how malware connects across your filesystem and database so you can eliminate it at the root.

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
* Eliminates the risk of password theft, keystroke loggers, and credential stuffing attacks entirely.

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
* Detects unfamiliar and rogue PHP files dropped into your WordPress root directory — the primary location hackers use to plant web shells and stealth scripts.

**🤖 Anti-Spam CAPTCHA & Bot Defense**
* Block automated spam bots on login pages, user registration, lost password, and comment forms.
* Native integration with privacy-first **Cloudflare Turnstile** and **Google reCAPTCHA v2/v3**.

**🚑 Fatal Error Auto-Heal (White Screen of Death Protection)**
* Uses WordPress drop-in technology (`wp-content/fatal-error-handler.php`) to catch fatal PHP errors before your site goes down.
* Automatically detects crashing plugins or themes, safely isolates them, and prevents the dreaded "White Screen of Death" (WSOD).

**🗄️ Database Security Scanner & One-Click Backup**
* Scans database tables (`wp_options`, `wp_users`, `wp_posts`) for rogue admin users, SEO spam keywords, and malicious scripts.
* Includes a built-in one-click database backup tool so you can create a safe restore point before cleaning malware.

**📊 Real-Time File Upload Scanner**
* Automatically checks all media uploads, plugins, and theme ZIP files for malicious code before they are saved to your server.

**🔍 Google Safe Browsing & Blacklist Monitor**
* Check if your website has been flagged by Google as "Deceptive site ahead" or "Site contains harmful programs".
* Monitor your domain reputation directly from your WordPress dashboard.

**🛠️ One-Click Security Hardening**
* Apply WordPress hardening standards instantly:
  * Disable the built-in WordPress theme/plugin file editor.
  * Block PHP execution in the `/wp-content/uploads/` directory.
  * Disable open directory browsing.
  * Block XML-RPC pingback and brute-force vectors.
  * Block REST API username enumeration (`/wp-json/wp/v2/users`).

**⚠️ Automated Security Alert Emails**
* Receive clear email alerts when malware or unauthorized file changes are detected.
* Built-in Anti-Email-Storm protection and hourly rate limiting prevents inbox spam during bot attacks.

---

== 🌟 Pro Features — Advanced Protection & Automation ==

**Nexura Security Pro** extends the free version with powerful automation, advanced scanning, and robust protection:

* **Tokenizer-Based Smart Scanner** — Uses PHP's `token_get_all()` AST engine to detect zero-day backdoors and polymorphic malware that regex-based scanners miss entirely.
* **Automated Malware Cleanup** — One-click automated removal of detected malware without needing developer access.
* **WordPress Core Auto-Restore** — Downloads clean copies of modified core files from WordPress.org and replaces them using atomic, crash-safe file writes.
* **File Quarantine System** — Moves suspicious files to an isolated, execution-blocked quarantine zone where they cannot cause harm while you review them.
* **Custom Login URL (Hide wp-admin)** — Rename `wp-login.php` and `wp-admin` to a secret URL, which helps reduce automated brute-force traffic before they even reach your login page.
* **HTTP Security Headers** — Add Content-Security-Policy (CSP), HSTS, X-Frame-Options, Permissions-Policy, Referrer-Policy, and more. Includes Recommended, Strict, and Custom presets.
* **REST API Security** — Block unauthenticated REST API access and prevent username enumeration via `/wp-json/wp/v2/users`.
* **Enterprise WooCommerce Security Mode** — Comprehensive eCommerce protection including Fake Customer Registration Honeypot, Cart/Coupon Abuse Protection, Checkout Card Testing limits, and REST/AJAX limits, with payment gateway webhook whitelisting.
* **Vulnerability Audit** — Automatically detects plugins, themes, and WordPress core versions with known CVEs (Common Vulnerabilities and Exposures).
* **Database Optimizer** — Removes post revisions, expired transients, orphaned metadata, and spam comments to improve database performance.
* **Storage Cleanup Scanner** — Safely identifies unused images, PDFs, and orphaned upload files to reclaim disk space.
* **Plugin Conflict Cleaner** — Detects and safely removes database leftovers from conflicting or previously deleted security plugins.
* **Security Trust Badge** — Display a dynamic "Protected by Nexura Security" seal on your website to build visitor confidence.
* **📡 Active Visitor Monitoring** — Real-time visitor tracking dashboard with live stats, 4 interactive charts (Traffic Trend, Browser, Device, OS), auto-refreshing visitor table, and intelligent bot detection.
* **📌 Visitor Stats Shortcodes** — 5 shortcodes (`[nexura_visitors]`, `[nexura_stats]`, `[nexura_live]`, `[nexura_popular]`, `[nexura_page_views]`) to display live security and visitor stats anywhere on your site.
* **Scheduled Automatic Scans** — Set malware scans to run every 2 hours, daily, weekly, or monthly — fully automatic, no manual action required.
* **Advanced Audit Logs** — A complete, tamper-evident log of every security event, user login, file change, settings modification, and admin action.
* **Priority Support** — Direct access to the Nexura Security expert team for fast, personalized help.

[Upgrade to Nexura Security Pro →](https://nexurasecurity.com)

---

= 🔗 Third-Party Services & External API Connections =

To provide comprehensive security, Nexura Security connects to several trusted third-party services. **All connections are opt-in — nothing is sent automatically without your explicit action.** Here is a complete and transparent list:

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
*When:* Only when you manually trigger a Safe Browsing check from the dashboard.
*Links:* [Google Privacy Policy](https://policies.google.com/privacy) | [Safe Browsing Terms](https://developers.google.com/safe-browsing/terms)

**5. VirusTotal API**
*Used for:* Scanning file hashes against 70+ antivirus engines to detect malware.
*Data sent:* Only the SHA-256 cryptographic hash of the file. The actual file is NEVER uploaded.
*When:* Only during a manual malware scan when unknown files are detected and the feature is enabled.
*Links:* [VirusTotal Privacy Policy](https://docs.virustotal.com/docs/privacy-policy) | [VirusTotal Terms](https://docs.virustotal.com/docs/terms-of-service)

**6. Nexura Threat Intel Cloud**
*Used for:* Syncing the latest WAF rules, malicious IP blocklists, and malware detection signatures.
*Data sent:* Blocked attacker IP addresses and blocked payload patterns (anonymized). No personal user data is ever collected.
*When:* Only when Global Threat Intelligence is enabled in settings.
*Links:* [Nexura Privacy Policy](https://nexurasecurity.com/privacy-policy) | [Nexura Terms](https://nexurasecurity.com/terms-conditions)

**7. WordPress.org API**
*Used for:* Downloading official WordPress core file checksums for integrity scanning and official WordPress ZIP files for the Core Auto-Restore feature.
*Data sent:* WordPress version; folder name and version of compared plugins and themes.
*When:* During core file integrity checks or when Core Auto-Restore is triggered.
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

= 1.0.27 =
* **Critical Fix (Pro):** With WooCommerce Security switched on, error messages in the shop (such as "Email address is a required field") disappeared, and the classic checkout accepted orders with missing details.
* **Critical Fix:** With CAPTCHA keys saved, the classic WooCommerce checkout refused every order, and customers could not log in or reset their password on the My Account page. The CAPTCHA is now shown on these forms and renewed after each mistake.
* **Fix:** A CAPTCHA that is switched off, has no keys, or whose provider cannot be reached no longer blocks customers.
* **Fix:** Google reCAPTCHA v3 no longer stops the WooCommerce login.
* **Fix (Pro):** The card testing limit counts only failed payments. Forgotten fields and cash on delivery orders are never limited. It now also protects the block checkout.
* **Fix (Pro):** Limits for coupons, registration, login and requests suit shops whose customers share one mobile network address, and end on time.
* **Fix:** The firewall's request limit no longer blocks a whole busy shop behind an unknown proxy, and visitors with an uncertain reputation are not refused when no CAPTCHA is set up.
* **Critical Fix:** About one of 160 ordinary pictures was refused on upload as "PHP inside media file", because three random bytes looked like a PHP tag. Real hidden code is still blocked.
* **Critical Fix (Pro):** The unused image finder recognizes images in galleries of other plugins, variation galleries, WPBakery, Elementor, short descriptions, reviews, sliders, settings and theme files, and checks again before moving a file. It is also much faster in big shops.
* **Critical Fix:** With Threat Intelligence switched on, ordinary files of paid plugins such as Elementor Pro were reported as "High" risk. Unsuitable cloud rules are now left out, and they never replace the built-in rules.
* **Fix (Pro):** The Account page shows the plan of your license instead of "FREE" when a license is active, and the "Upgrade" menu item is hidden.
* **Fix (Pro):** After a license ends, Pro pages show the upgrade page instead of staying at "Loading...".
* **Scanner accuracy:** JavaScript files that page builders such as Essential Addons and Elementor keep in the uploads folder are no longer reported as "Suspicious Executable Upload". They are judged by their code: hidden code, card data theft and redirects are still reported. Old false alarms disappear after the update.
* **Critical Fix:** Smart Scan and every plugin update could remove known threats from the list although the files were still infected. Known threats now stay until they are really gone. After this update, one full scan runs in the background.
* **New:** Every plugin, theme or WordPress version is scanned shortly after it is installed or updated, and you get an email if it contains dangerous code.
* **New:** File Integrity works by itself: it records a baseline, checks it daily in small steps that suit shared hosting, and emails you about PHP files that were added or changed outside a normal update. Files identical to the WordPress.org copy are accepted.
* **New:** Email alert when Google Safe Browsing marks your site as unsafe, and a short setup guide on the dashboard of new sites.
* **Fix:** The settings page showed email alerts as off although they were on, and saving the page switched them off. Please check this setting.
* **Fix:** Deleting the free copy after switching to Pro no longer deletes settings, schedules and quarantined files.
* **Performance:** About 20 fewer database queries on every page (WordPress 6.4 or newer).
* **New:** CAPTCHA tab in Login Security.
* **New:** The dashboard says so when WP-Cron has stopped and scheduled scans are waiting, instead of showing "Monitoring Active".
* **Fix:** The firewall no longer leaves "failed to open stream" entries in the WooCommerce logs when its data files do not exist yet.
* **Critical Fix:** With Force SSL on and a site address that starts with www, the domain without www answered "403 Forbidden". Both forms now work and lead to your site address, also behind Cloudflare and other proxies. Existing `.htaccess` rules are corrected automatically after the update.

= 1.0.26 =
* **Scanner accuracy:** Removed false alarms on Nexura's own data and firewall files, firewall loaders of other known security plugins, `.htaccess` backups, WordPress and Elementor caches with YouTube videos, files of other apps on the same hosting, and files that contain only `exit`. Old false alarms are removed automatically after the update.
* **Scanner security:** A firewall loader is now trusted only when its complete code is verified. Before, code added to such a file could be missed.
* **New:** The malware scan reports MySQL triggers that change users, settings or content, and database logs written inside the website. Harmless triggers of other plugins are shown as "review" only.
* **New:** Defense against automated and AI attack tools (such as ARTEX): known tool names, SQL that writes files, creates triggers or adds users, rapid probing for secret or missing files, and repeated attack variations. Real search engines are verified and never stopped by the probing check.
* **New:** Protection against password attacks on one account from many IP addresses. The account is never locked, and addresses its owner already used keep the normal limit.
* **New:** Login Security shows the addresses blocked by the firewall, with an Unblock button.
* **Critical Fix:** On new installations, and on servers that ignore `auto_prepend_file`, the firewall was shown as active but did not run until the settings were saved. It now starts from the plugin in these cases.
* **Critical Fix (Pro):** Clean and Clean All check every finding again first, never delete core, configuration or merely unusual files, and keep a snapshot. Deleted files can now be restored.
* **Fix (Pro):** Database cleaning now really cleans the reported item and keeps an undo copy. Normal posts with videos or embeds are no longer changed to drafts.
* **Fix:** Reinfection Guard no longer shows "Critical" because of scheduled tasks left behind by removed plugins, and several harmless findings no longer add up to a high score.
* **Fix:** The dashboard now counts critical findings together with high-risk findings, and cards no longer run off the screen on smaller laptops.
* **Fix:** Folder permissions are no longer called insecure on Windows servers, and deleting all plugin data on uninstall now also removes login data stored with user accounts.
* **Critical Fix (Pro):** Customers and members whose user name contains words such as "test" or "admin" are no longer blocked after registration; affected accounts are released automatically. Unapproved administrator accounts now send an alert and can be approved or deleted under Database IDS.
* **Critical Fix:** Administrators promoted on the Users page, or present after moving or restoring a site, are no longer demoted by the hidden administrator check.
* **Changed (Pro):** The SSL generator only created self-signed test certificates and was removed. The SSL page now shows the real certificate of your site and sends an alert 14 days before it expires.
* **Fix (Pro):** WAF Analytics now shows real blocked requests, countries and recent attacks. Placeholder numbers and the simulated CPU chart of the malware scan were removed.
* **Fix (Pro):** Privacy & Data now works: shortened IP addresses in logs, log retention, personal data export and erasure, and deleting all logs.
* **Fix (Pro):** The AI chat now knows your security score, settings and number of findings, so its answers fit your site.
* **Fix:** The "Restrict REST API" hardening option now works. Shops, forms and embeds stay available to visitors.
* **Fix:** The whitelist now works on Windows servers and symlinked folders, and for database items.
* **Fix:** Behind a proxy or CDN that is not configured, one attacker can no longer get all visitors banned.
* **Fix:** The lockout message shows the real lockout time. SEO and search crawlers (Ahrefs, Semrush, Baidu, Petal and others) are no longer treated as attackers.

= 1.0.25 =
* **New:** Passkey login (WebAuthn / FIDO2). Users can add passkeys (fingerprint, face, screen lock or security key) on the Nexura 2FA page and sign in with "Log in with a passkey" on the login page. A passkey also satisfies 2FA. Free, verified on your own server.
* **Compatibility:** Tested with WordPress 7.2 "Vince" and PHP 8.x.
* **Critical Fix (Pro):** Pro licenses and trials are now verified by Freemius only. Removed the extra remote verification layer that could lock paying customers and trial users out of Pro features when the remote service had a temporary problem.
* **Critical Fix (Pro):** Removed the remote file-integrity check that could show a false "Pro files have been modified" warning after updates; any old warning is cleared automatically.
* **AI Fix (Pro):** Fixed Claude AI requests failing with current models (unsupported temperature setting), read the correct text block from responses, and allow longer responses so large files are not cut off.
* **AI Fix (Pro):** Removed unsupported temperature settings for OpenAI GPT-6 and Gemini, sent the Gemini API key in a header instead of the URL, and automatically upgrade retired models (Claude 3.x, GPT-4.x, Gemini 2.0/2.5) to current ones.
* **Fix (Pro):** Security alert emails are now always sent through your site's own mailer (works with any SMTP plugin), and the hourly email limit is enforced correctly.
* **Fix (Pro):** Cloud Backup now uses your real license for upload, list and restore; the license key is no longer exposed in the browser.
* **Fix (Pro):** Database malware scanner now reads posts and meta in batches, preventing out-of-memory errors on large sites and WooCommerce stores.
* **Fix:** Privacy Engine page no longer causes a fatal error when Pro is not active.
* **Scanner:** New detections for web shells and backdoors: user input run as a function, include of user input, shell backticks, dangerous callbacks (array_map/call_user_func), uploader backdoors, hidden administrator creation, function names split into pieces or hex-encoded, PHP hidden inside images and icons, and malicious .htaccess / .user.ini rules (PHP on images, auto_prepend_file, search-engine redirects).
* **Scanner:** Now scans every PHP-executable extension (.phtml, .php7, .phar, .inc ...), mu-plugins, and fake images; files back-dated by attackers are no longer skipped by Smart Scan, and a full scan is forced at least every 7 days.
* **Scanner:** Fixed folders being scanned twice and malware hiding in folders named like trusted ones (e.g. uploads/cache/ or uploads/nexura-security/).
* **Scanner:** Far fewer false alarms: plain string joining and harmless hex escapes in regexes are no longer reported; empty "Silence is golden" index.php files are ignored; WordPress.org checksum lookups retry quickly after a network error and support every locale.
* **Scanner:** Bundled signatures now also apply to real-time and single-file checks (they were only loaded during a full scan).
* **Scanner:** Self-healing: a file that crashes PHP is skipped and reported for manual review instead of stopping the scan; abandoned scans are cleaned up automatically; repeated matches no longer inflate the threat count.
* **Firewall:** Now blocks pipe and subshell command injection, Log4Shell/JNDI, php:// and phar:// stream abuse, PHP object injection and more PHP extensions in uploads.
* **Firewall:** Fewer false blocks of real visitors: normal sentences such as "select one item from the list", searches containing "union select", and reviews containing quotes and dashes are no longer blocked.
* **Firewall Fix:** Learning mode now only logs; previously it could still block and ban visitors.
* **Security Fix (Pro):** Community learning rules can no longer hide strong detections, "mark as safe" decisions are kept on your site, and the learning database is contacted once per 12 hours instead of for every flagged file.
* **Readme:** Clearer Free vs Pro description and added Freemius and Pro cloud service disclosures.
* **Upgrade Fix:** Database tables and protected folders are now updated automatically after a plugin update (previously only on first activation), so sites updating from older versions get every new feature without reactivating.
* **Upgrade Fix:** After switching from Free to Pro, the early-boot firewall now points to the active copy of the plugin, and the scanner no longer reports the other Nexura copy.
* **Storage Cleaner Fix (Pro):** Images still in use are no longer listed as unused: the scanner now checks image URLs in content (including resized copies), custom fields (ACF and similar), site icon, logo, widgets, category images and WooCommerce galleries, and keeps recent uploads and images attached to existing pages for review.
* **Storage Cleaner Fix (Pro):** Two files with the same name no longer overwrite each other in the Cleanup Bin, a restore never overwrites a newer file, and the bin folder is protected on Apache 2.4.
* **DB Optimizer Fix (Pro):** Cleanup now also removes comments, comment meta and category/tag links left behind by deleted posts, recounts categories and tags, and clears expired network transients.
* **DB Optimizer Fix (Pro):** "Restore default .htaccess" no longer breaks sites installed in a sub-folder, refuses to run if the backup fails, and shows the real result; the indexing tool no longer adds a duplicate index on WordPress 6.6+; failed requests no longer leave buttons stuck.
* **Security Fix (Pro):** Shared blocklist reports now come only from licensed sites, sent without slowing down visitors; database scan alerts are sent with your site's own mailer.
* **Pro:** Added a "7-day free trial" link on Pro feature pages.
* **Security Fix:** 2FA can no longer be skipped by logging in through XML-RPC with only the password (Application Passwords keep working), each 2FA code works only once, and "remember this device" cookies can no longer be forged from a database copy.
* **Security Fix:** Correct visitor IP behind same-server reverse proxies (nginx, Varnish, LiteSpeed). Before, every visitor looked like 127.0.0.1: the firewall skipped all checks and one attacker could lock out everyone. All features now use one shared, spoof-safe IP detection.
* **Fix:** Login lockouts now end after the configured time (they could last 24 hours).
* **Fix:** reCAPTCHA no longer blocks the WordPress mobile app or Jetpack, and no longer locks you out when Google cannot be reached.
* **Fix:** Magic login links keep working when email security scanners (Outlook, Gmail) open them first.
* **Fix:** Leaked-password check no longer locks administrators out: dashboard users must set a new password right after login.
* **Privacy:** The dashboard no longer sends attacker IPs to an outside GeoIP service or loads flag images; countries come only from Cloudflare or your server's GeoIP module.
* **Fix (Pro):** Geo-Blocking now also works with server GeoIP modules and clearly shows whether country detection is available on your site.

= 1.0.24 =
* **Security Hardening:** Eliminated dynamic PHP file loading in the malware scanner in favor of inline heuristic scanning, and added strict option allowlist/denylist sanitization to JSON settings import.
* **Security Hardening:** Hardened admin UI against Stored/DOM XSS across scan results, logs, active monitoring, diff viewer, dashboard GeoIP, WAF analytics, and AI chat.
* **Security Hardening:** Added strict `ABSPATH` boundary checks, core option deletion protection, and config file allowlists in Reinfection Remediator and File Diff Viewer; hardened `unserialize()` with `allowed_classes => false`.
* **Security Hardening:** Verified Cloudflare CIDR ranges before trusting `CF-Connecting-IP` headers to prevent IP spoofing, switched webhook delivery to `wp_safe_remote_post()`, added `Secure`/`HttpOnly`/`SameSite` cookie flags, and added rate limiting to the visitor tracker endpoint.
* **Critical Bug Fix:** Fixed a pre-boot WSOD issue in the legacy WAF fallback path (`vendor/nexura-sys/src/nexura-waf.php`) for sites upgrading from older versions.
* **Bug Fix:** Fixed Instant Hardening toggles failing due to `sanitize_key()` lowercasing, fixed Ghost Admin Protection strict integer/string mismatch that could demote newly created admins, and fixed 2FA 403 blocks when Custom Login URL is active.
* **Bug Fix:** Fixed Fatal Error drop-in theme reset edge case, broken class namespaces in Pro file manager/auto-fixer/logger, hardcoded plugin directory path in AI Auto-Fixer, broken DB IDS menu slug, Security Score option checks, Cloudflare IP sync path mismatch, PHP 8.x cron array warnings, and complete cron cleanup on deactivation.
* **AI & Scanner Updates:** Updated retired/deprecated AI models (Claude, Gemini, OpenAI, and Cloudflare Workers AI) with automatic migration for existing saved settings; updated PHP EOL vulnerability checks for 2026 standards (PHP 8.1/8.2 EOL); fixed WAF learning mode handling and reduced SQLi comment false positives.
* **Compliance:** Updated Third-Party Services disclosures in `readme.txt` and ensured Reinfection Guard Free-tier consistency.

= 1.0.23 =
* **Feature / UX Enhancement:** Improved Scan Results table to clearly display affected file and database paths, line numbers, and threat types for free users, allowing seamless manual investigation and remediation.
* **Enhancement:** Enhanced false-positive filtering for safe vendor packages (Freemius SDK, Composer, Squizlabs) to prevent false alerts on clean vendor files.
* **Enhancement:** Hardened root script detection to only flag `.sh`, `.phar`, and `.py` scripts when placed directly in the WordPress root directory (`ABSPATH`).
* **Bug Fix:** Fixed defacement regex pattern to prevent false alarms on innocent code comments containing "owned by".
* **Security Hardening:** Updated Vulnerability Scanner PHP checks to flag End-of-Life PHP versions (< 8.0) and warn against unpatched vulnerabilities (CVE-2024-4577).
* **Compliance:** Ensured 100% adherence to WordPress.org Plugin Guidelines for clean admin UI and unobtrusive upgrade options.

= 1.0.22 =
* **Critical Fix:** Fixed a fatal error ("There has been a critical error on this website") on sites with an active trial or license running the WordPress.org version, caused by loading Pro files that are not included in the free build.

= 1.0.21 =
* **Major Feature (Free):** Added Reinfection Guard & Root Cause Analyzer to detect why WordPress malware keeps returning after cleanup. Scans hidden MU-plugins, rogue drop-ins, unauthorized uploads PHP scripts, database persistence, and configuration tampering.
* **Feature:** Added dynamic PHP Reflection and Active Plugin Registry analysis for WP-Cron persistence checks, providing 100% false-positive free compatibility across 60,000+ third-party WordPress plugins.
* **Enhancement:** Added responsive dark cybersecurity dashboard for Reinfection Guard with 10-item pagination, instant search filtering, and interactive Cytoscape attack vector map.
* **Enhancement:** Added shared hosting safeguards and timeout protection for deep uploads directory scanning.
* **Enhancement:** Integrated Freemius SDK licensing directly with Reinfection Guard evidence access controls.

= 1.0.20 =
* **Critical Fix / Security Hardening:** Implemented Anti-Email-Storm Protection and Smart Rate Limiting in `Alert_System` to prevent servers from exhausting 100% hourly email quotas and getting blocked by hosting providers during botnet and brute-force attacks.
* **Feature:** Added configurable Hourly Email Rate Limit (default 5 emails/hour) with automated transient digest queue buffering.
* **Enhancement:** Added Brute-Force Alert Smart Policy with 15-minute cooldown, filtering out random botnet dictionary scans while preserving instant alerts for attacks targeting actual administrator accounts.
* **Bug Fix:** Fixed Visitor Tracker anomaly speed detection to apply a 1-hour cooldown transient and strict severity gating, preventing rapid email loops on fast browsing or web crawlers.
* **Bug Fix:** Added 24-hour source deduplication to Real-Time Scanner option hooks to prevent recurring alert emails on dynamic option updates.
* **Bug Fix:** Prevented duplicate alert emails on scan completion by dispatching webhooks instead of double emailing.
* **Bug Fix:** Protected Auto-Heal Drop-in crash notifications and Scheduled Scan reports with hard cooldown limits to eliminate email loops during site recovery.

= 1.0.19 =
* **Bug Fix:** Fixed a UI glitch in the loading button icon by switching from Dashicons to the plugin's native spinner.
* **Bug Fix:** Resolved a false-positive issue in the Plugin Conflict Cleaner where WooCommerce's Jetpack dependencies caused continuous false alerts.
* **Bug Fix:** Fixed a bug in the File Snapshots viewer where the PRO verification logic incorrectly hid snapshots for users with an active lifetime license.
* **Enhancement:** Added a "Clean All Logs" button to the IP Intelligence page, complete with a custom modal, to allow users to easily clear local or staging brute force logs.
* **Security:** Added 2026 modern JS malware signatures to detect obfuscated arrays (Balada Injector, Sign1) and dynamic script injections (ClearFake).
* **Security:** Expanded PHP backdoor signatures to block modern WP action hook droppers, variable function evasions, and known webshells (WSO, B374k).
* **Bug Fix:** Resolved a critical bug where malware scans would crash at 96% with a 500 error if the server's `mail()` function was disabled or misconfigured.

= 1.0.18 =
* **Security Hardening:** Upgraded security-sensitive MD5 hashes to SHA-256 (CAPTCHA cookies and core file restorer) to prevent cryptographic collisions.
* **Security Hardening:** Fixed XML-RPC payload inspection to decode HTML/XML entities, catching obfuscated attack strings.
* **Security Hardening:** Switched Remember Device cookie to use `SameSite=Strict` and constant-time `hash_equals()` comparison.
* **Bug Fix:** Removed infinite redirect loop caused by conflicting `wp_login` actions with third-party separate-prompt 2FA.
* **Bug Fix:** Prevented fatal errors on deleted users during 2FA login checks.
* **Bug Fix:** Handled object cache compatibility by switching scan caching to the WordPress Transient API.
* **Bug Fix:** Removed deprecated `FILTER_SANITIZE_URL` usage for WAF log tracking.
* **Enhancement:** Added a visual warning banner when 0 recovery codes are remaining for Two-Factor Authentication.
* **Enhancement:** Improved multiple hardcoded strings to be properly translatable (i18n) and corrected escaping (`esc_js`, `esc_html__`).
* **Code Health:** Verified that Nexura Security is not affected by the deprecated `WP_Http_Curl` class, as the core does not use it.

= 1.0.17 =
* **Bug Fix:** Fixed an issue where the malware scanner incorrectly reported "0 issues found" despite detecting malware.
* **Bug Fix:** Added specialized signatures to detect and clean zero-day obfuscated malware droppers.
* **Bug Fix:** Fixed a JavaScript crash ("Canvas is already in use") on the dashboard charts.
* **Bug Fix:** Restored missing backend logic for the WooCommerce XML-RPC Protection toggle.
* **Bug Fix:** Fixed WooCommerce Coupon Abuse Protection hooks to correctly block automated attacks on all WooCommerce versions.

= 1.0.16 =
* **Important Bug Fix — No More "Website Down" After Saving Settings:** Some users on certain hosting providers (like Bluehost, HostGator, and SiteGround) experienced an HTTP 500 error after enabling the Web Application Firewall. We've completely fixed this! Your site will now stay online no matter which hosting you use.
* **Smart Auto-Recovery:** We've added a new safety net to the plugin. If a security setting ever causes an issue on your server, the plugin will now automatically detect it within seconds and quietly undo the change — so your website stays live without you having to do anything.
* **Better Spam Protection:** Our comment spam blocker is now even smarter. We've added 8 new spam link domains to the blocklist that bots were actively using to sneak through (`shorturl.fm`, `t.ly`, `goo.su` and more). Spam comments with these links will now be blocked automatically before they ever appear on your site.
* **Pro Feature Safety Upgrade:** The same "no more website crashes" fix has been applied to the Pro Server Lock feature, making it safe to use on all types of hosting environments.

= 1.0.15 =
* **WAF Hardening — Unified Bootstrap Architecture:** Completely redesigned the WAF loading mechanism to use a fail-safe `nexura-waf-bootstrap.php` proxy file at the server root. This eliminates fatal errors when the plugin folder is renamed, moved, or the Pro version is installed alongside the free version.
* **Fix — Pro Path Compatibility:** Resolved a fatal error (`Failed opening required 'nexura-security-pro/nexura-waf.php'`) that occurred on sites where the plugin was installed as `nexura-security` while `.htaccess` still referenced the old `nexura-security-pro` path.
* **Fix — WAF Dashboard API (Pro):** Fixed undefined variable warnings (`$total_activity`, `$recent_attacks`, `$top_countries`, `$error_rate`) in the WAF Analytics REST endpoint that caused the dashboard charts to fail to load on Pro installations.
* **Fix — DB Optimizer API (Pro):** Fixed `foreach()` on `null` PHP warnings in the DB Optimizer Stats and Table List endpoints, which caused JSON parse errors preventing the Database Optimizer page from loading on some hosting environments.
* **Enhancement — Old Pro Plugin Auto-Deactivation:** The plugin now automatically detects and deactivates the old standalone `nexura-security-pro` plugin on activation, displaying a clear admin notice to prevent conflicts and fatal errors.

= 1.0.14 =
* **Enterprise WooCommerce Security Module:** Complete overhaul providing granular protection against Checkout Abuse, Cart/Coupon spam, and Fake Registrations using Honeypots and advanced Rate Limiting. Also blocks WooCommerce REST API scraping and account enumeration, while automatically whitelisting legitimate webhooks from Stripe, PayPal, and Mollie.
* **Advanced Database Malware Scanner:** The malware scanner now scans deep inside `wp_options`, `wp_postmeta`, `wp_usermeta`, and Custom Tables for hidden JavaScript injections, encoded PHP, SEO spam, and backdoor iframes. 
* **Database Optimization & Log Retention:** Added automatic WP-Cron log cleanup with customizable retention policies (7 days to 1 year) to prevent your database from ballooning in size.
* **Hardened Filesystem Operations:** We've introduced a 3-layer security model for advanced filesystem operations (like `chattr`). Now strictly opt-in, properly capability checked, and fully audited.
* **Centralized Permission Engine:** Upgraded access controls across 30+ files to use a new centralized `Nexura_Security::can_manage_security()` method, making the plugin more reliable and extensible.
* **Advanced Backdoor Detection:** We've completely overhauled our malware signature engine! The new system is highly optimized, fully transparent, and now includes enhanced detection rules for the latest WordPress malware variants (including WP-VCD).
* **Hardened Passwordless Logins:** Magic Link authentication is now even more secure with strict account-level rate limiting and ultra-secure session handling to prevent brute-force abuse.
* **Ultra-Fast Local Geo-Blocking:** We've integrated the industry-standard MaxMind GeoLite2 database! Enjoy lightning-fast country detection natively on your server, acting as a robust fallback for sites not using Cloudflare.
* **Strict Security Headers:** Refined our Security Headers engine to enforce rock-solid protections accurately across both Free and Pro versions without conflicting with advanced server setups.
* **Dashboard Polish:** Improved threat visibility in your Nexura Dashboard with enhanced, intuitive color-coded badges for Critical security alerts.
* **Core Optimizations:** Under-the-hood privacy improvements with a new proprietary server-side IP geolocation engine that keeps your visitors' data secure and private.

= 1.0.13 =
* **Major Upgrade (Unified Architecture):** We have completely rebuilt the plugin core! Free and Pro versions are now merged into a single, highly optimized codebase. Enjoy lightning-fast performance, zero plugin conflicts, and a seamless experience.
* **Instant Pro Upgrades:** Upgrading to Pro is now easier than ever! No need to download or manage separate "Pro" plugins. Simply activate your license, and all premium enterprise features unlock instantly within your existing dashboard.
* **Performance Boost:** Removed legacy dual-WAF loading constraints, significantly reducing server response times and lowering CPU usage across all hosting environments.
* **Fix:** Enhanced dynamic path resolution to ensure maximum compatibility with advanced WordPress setups and custom deployment workflows.

= 1.0.12 =
* **Enhancement:** Streamlined the Pro license activation process for a seamless, instant upgrade experience without caching delays.
* **Enhancement:** Improved menu integration with the Freemius SDK for a cleaner admin dashboard experience.
* **Fix:** Resolved a critical initialization issue in the Pro module loader to ensure maximum stability on all hosting environments.
* **Fix:** Restored and optimized the 3D Geo-Location Map visualization within the WAF Analytics dashboard.
* **Fix:** Addressed a display issue on feature preview pages to ensure smooth navigation for Free tier users.

= 1.0.11 =
* **Feature:** Added Vulnerability Scanner to detect known CVEs in plugins and themes.
* **Feature:** Added Security Audit Logs for comprehensive tracking of user actions and security events.
* **Feature:** Added Security Headers Manager (HSTS, X-Frame-Options, CSP, X-XSS-Protection).
* **Feature:** Added DB Security & Safe Cleanup module to optimize database and clear malicious transients.
* **Feature:** Added Cron Job Auditor to detect hidden malicious WordPress scheduled tasks.
* **Feature:** Added Security Score & Reporting for real-time site posture analysis.
* **Performance:** Completely decoupled and removed the Freemius SDK for a faster, fully independent architecture.
* **Performance:** Reduced Cloud Threat Intelligence signatures highly targeted PHP/WordPress malware signatures — eliminates false positives and dramatically speeds up scans.
* **Performance:** Added a 1.5-second CPU breathing gap between scan steps to prevent server CPU overload on shared hosting.
* **Performance:** Reduced per-step scan execution time from 10s to 6s for better server resource balance.
* **Fix:** Fixed a fatal error that occurred when specific plugin files were missing or manually deleted.
* **Fix:** Malware scan no longer flags legitimate theme/plugin files with Windows binary (Armadillo, UPX, PE32) or domain-matching YARA rules.
* **Fix:** Database options and post content scan now uses targeted injection detection (eval/script/iframe) instead of generic cloud YARA patterns — eliminates thousands of false positives.
* **Fix:** Moved hardcoded malware regex patterns to encoded external file to prevent cPanel ClamAV from flagging the plugin ZIP during upload.

= 1.0.10 =
* **Security:** Added Base64 and Hex payload decoding to the WAF — catches obfuscated malware that bypasses standard filters.
* **Security:** Added Wp2shell Zero-Day blocking rule (CVE-2026-60137 / CVE-2026-63030).
* **Security:** Fixed SSL verification in Rescue Script — `CURLOPT_SSL_VERIFYPEER` is now `true` to prevent MITM attacks.
* **Security:** Replaced `esc_url_raw` with `wp_validate_redirect()` in 2FA login to prevent Open Redirect attacks.
* **Security:** Secured dynamic table names with `preg_replace` sanitization in DB Backup and Plugin Conflict Cleaner.
* **New Feature:** Ghost Admin Protection — detects and automatically demotes rogue administrator accounts injected via SQL injection or zero-day exploits. Runs a background scan every 12 hours.
* **Chore:** Version bumped to 1.0.10.

= 1.0.9 =
* **Fix:** Reduced plugin tags to comply with WordPress.org 5-tag limit.
* **Fix:** Shortened plugin short description to comply with 150-character limit.
* **Enhancement:** SEO and metadata improvements for WordPress.org listing.

== Upgrade Notice ==

= 1.0.27 =
Important: known threats no longer disappear from the scan results, new versions of plugins are scanned after each update, and WooCommerce checkout, login and password reset work with CAPTCHA. Please check your email alert setting. Recommended for all users.

= 1.0.26 =
Important update: removes false malware alarms, makes Clean All safe, starts the firewall on sites where it did not run, and adds defense against automated and AI attack tools such as ARTEX. Recommended for all users.

= 1.0.25 =
Adds passkey login. Important security update: closes a 2FA bypass via XML-RPC, fixes visitor IP detection behind proxies and login lockout length, improves the malware scanner and firewall, and makes Pro licenses, trials, AI repair and backups reliable. Recommended for all users.

= 1.0.24 =
Important security and stability update: Hardens admin UI and file remediation, fixes Instant Hardening toggles, Ghost Admin detection, Custom Login + 2FA compatibility, WAF learning mode, and updates AI models and 2026 PHP EOL checks. Recommended for all users.

= 1.0.23 =
Recommended update: Enhances malware scanner accuracy, eliminates false alarms on safe vendor libraries, displays detected file paths and line numbers, and updates PHP EOL vulnerability checks.

= 1.0.10 =
Major security hardening release. Adds Ghost Admin Protection, WAF encoded payload decoding, Wp2shell zero-day blocking, SSL MITM fix, and Open Redirect protection. **Strongly recommended for all users.**

= 1.0.3 =
This update adds automated HTML security alert emails and important stability improvements. Update recommended for all users.

= 1.0.1 =
First stable release. Install now to protect your WordPress website with enterprise-level security — completely free.
